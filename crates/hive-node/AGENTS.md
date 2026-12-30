# `crates/hive-node/` — Sovereign Peer Daemon (`hived`) Contract

## Purpose
Owns the async Tokio + Axum HTTP/WebSocket daemon (`hived`), centralized governed outbound HTTP transport, deny-by-default Enterprise RBAC + OIDC middleware, peer gossip/federation loops, optional local Ollama consolidator, and the embedded web visualizer (`/ui`).

## Ownership
- `crates/hive-node/src/main.rs` — CLI flags, daemon lifecycle, startup validation, offline `backup` subcommands.
- `crates/hive-node/src/api.rs` — Core/commercial/federation REST + WebSocket (`/v1/events`) Axum router.
- `crates/hive-node/src/cortex_api.rs` — Cortex, Self-Improve & Phase 2 SOTA REST handlers (`/v1/graph/snapshot`, `/v1/graph/layout`, `/v1/vault/sync`, `/v1/vault/canvas`, `/v1/vault/bases`, `/v1/inbox`, `/v1/inbox/:id/decide`, `/v1/serendipity`, `/v1/recall/turbo`, `/v1/blood/status`, `/v1/self-improve/{status,cycle,archive,restore/:id}`, `/v1/ingest/conversation`, `/v1/core-memory`, `/v1/core-memory/:block`, `/v1/core-memory/:block/history`, `/v1/context/pack`).
- `crates/hive-node/src/preflight_api.rs` — Native Hive Preflight REST handlers (`/v1/preflight/{route,check,record,inventory}`).
- `crates/hive-node/src/embedders/` — Pooled remote embedder clients gated through `ModelEgressGuard` (`OutboundGate::RemoteModel` fail-closed `0 B` in `local_only`).
- `crates/hive-node/src/enterprise_api.rs` — `enterprise_auth_middleware`, `route_required_permission()`, `/v1/enterprise/*`, and `/metrics`.
- `crates/hive-node/src/egress.rs` — Centralized `GovernedHttpClient` enforcing granular federation consent, atomic revocation barriers, and pre-send SQLite audit logging.
- `crates/hive-node/src/consolidator.rs` — Optional local Ollama Nurse-Bee sleep distillation.
- `crates/hive-node/src/embedders.rs` — Optional OpenAI/Ollama HTTP embedder adapters.
- `crates/hive-node/src/gossip.rs` — Periodic peer manifest/immune gossip loop (off under `local_only`).
- `crates/hive-node/src/ui.rs` + `crates/hive-node/ui_assets/` — Embedded HTML/CSS and modular JS command center & Cortex Graph visualizer served at `/ui` (`include_str!`), including `04b-graph-webgl.js` (WebGL2 instanced renderer auto-engaged above 2,000 nodes with Canvas2D fallback) and `11-self-improve-sota.js` (PSI/RSI + Undo Archive + Core Memory + Context Pack + Preflight UI).

## Local Contracts
- **Fail-closed RBAC:** Every REST and WebSocket route MUST be mapped explicitly in `route_required_permission()` (`enterprise_api.rs`). Unmapped routes return `403`.
- **Zero query-string credentials:** `enterprise_auth_middleware` rejects `?token=`, `?api_key=`, `?access_token=`, `?bearer=`, `?jwt=`, `?auth=` with HTTP `401`.
- **Multi-tenant enforcement:** All reads filter by `auth.scoped_tenant()`; writes validate `auth.write_tenant()`; single-item mutations return `404` on cross-tenant IDs.
- **Vault confinement:** `POST /v1/vault/sync` enforces `--import-dir` path confinement, rejects `..` and symlinks, and fails closed (`403`) under `--enterprise-auth` when `--import-dir` is unset.
- **UI security & compatibility:** Zero inline `onclick=`/`onchange=` handlers, strict text escaping, Bearer header auth only, HIVE MIND Cortex branding only (no `MapMe`/`mapme` strings), and preserve the existing Live 4-Step Walkthrough DOM contract.
- **Single outbound egress path:** All governed outbound HTTP goes exclusively through `GovernedHttpClient`.

## Work Guidance
- Keep engine logic in `crates/hive-core`; keep `api.rs` focused on HTTP parsing, auth scoping, error mapping, and event broadcast.
- Match all 10 Cortex route shapes and RBAC mappings to `docs/reverse-engineering/integration-architecture.md`.
- Validate embedded UI `<script>` syntax with `node --check` after editing `ui.rs`.

## Verification
```bash
cargo test -p hive-node
cargo build --release -p hive-node
```

## Child DOX Index
- None.
- Parent retains: repository-wide invariants, SHA-256 Git format, and release workflows.
