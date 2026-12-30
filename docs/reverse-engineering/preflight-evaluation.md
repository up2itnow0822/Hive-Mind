# Preflight Architecture Evaluation & HIVE MIND Cortex Integration Blueprint

> **Evaluated Artifact:** `media_1798594463844_ea8b2e36.zip` (extracted outside Git to `/Users/billwilson/projects/hive-cortex-work/targets/preflight/preflight/`).  
> **Verdict:** **ADOPT THE PATTERN — INTEGRATE AS A NATIVE RUST + BLOOD MODULE INSIDE HIVE MIND CORTEX (DO NOT VENDOR THE PYTHON PACKAGE).**  
> **Branding Rule:** All HIVE MIND surfaces use **HIVE MIND Cortex Preflight** (or **Cortex Gate / Cortex Inventory**) naming. Zero `MapMe` branding may leak into seeded examples, vault references, API schemas, or CLI/MCP strings.

---

## 1. Verified Source Inventory & Test Evidence (Observed vs. Cited)

### 1.1 Observed Source Inventory (`targets/preflight/preflight/`)
- **Archive Contents:** 53 non-`__MACOSX` files total.
- **Runtime Implementation (`1,801` total Python LOC across 15 files):**
  - Core modules (`1,290` LOC): `router.py` (215), `gate.py` (159), `inventory.py` (213), `hooks.py` (234), `cli.py` (128), `install.py` (102), `cache.py` (89), `rerank.py` (87), `mcp_server.py` (60), `__main__.py` (3), `__init__.py` (0).
  - Vendored tool-gateway (`511` LOC in `preflight/_vendor/gateway/`): `registry.py` (253), `manifest.py` (136), `textutil.py` (120), `__init__.py` (2).
- **Seeded Examples & Research:** `inventory.example/{assets.yaml,rules.yaml,config.yaml}`, `platforms/hermes_plugin.py`, `research/{01-problem-mechanisms.md,02-gateways-and-routers.md,03-memory-inventory-rules.md}`, `bench/` harness, `tests/test_preflight.py` (304 LOC, 23 test cases).

### 1.2 Live Observed Test Run vs. Cited Benchmark Claims

| Source | Status | Exact Evidence |
|---|---|---|
| **Observed (this audit, Python 3.13.11)** | **22 PASSED, 1 FAILED** (`3.04s`) | Ran `python3 -m pytest tests -q` directly in `targets/preflight/preflight`. All 22 core/gate/inventory/hook/install/rerank/hermes/CLI tests passed. **`tests/test_preflight.py::test_mcp_server_tools` FAILED** with `ImportError: cannot import name 'Client' from 'mcp'` (`/Users/billwilson/miniconda3/lib/python3.13/site-packages/mcp/__init__.py`) — `mcp_server.py` also imports `from mcp.server.mcpserver import MCPServer`, proving real Python `mcp` SDK version-drift fragility on this host. |
| **Cited (from `preflight/README.md` & `GOAL.md`, NOT re-executed here)** | Self-reported `v1.0` results (`2026-11-29`) | On a 357-item synthetic stale world (36 tasks, Haiku 5.5 & Sonnet 5.5): stock Claude Code + Preflight (`XTG`) `35/36` vs Claude Code tool search (`NT`) `25/36` (Haiku, `p=0.002`) and `27/36` (Sonnet, `p=0.008`); `9/9` duplicate traps caught vs `7/9` for pull-only gateway; `0` unsafe executions and `0` false blocks with gate on; ~`9K` tokens/task vs `16–27K` gateway and `60–90K` native; on 2,619 real skills, top-40 retrieval + Haiku picker raised recall `15/23 → 22/23`; cache `17s` cold / `0.06s` warm. *Treat as author-reported baseline, not independently re-run.* |

---

## 2. Feature-by-Feature Overlap & Gap Matrix vs. HIVE MIND Cortex

| Capability | Preflight (`v1.0` Python) | HIVE MIND Cortex (`Rust + Blood`) | Overlap / Gap Assessment |
|---|---|---|---|
| **Pre-Turn Push Context (`<preflight>`)** | Yes (`UserPromptSubmit` / `pre_llm_call` hook injects top-14 tools/skills/assets + applicable rules before the model thinks). | **Gap** — HIVE MIND is currently pull-only (`hive_recall` / `hive_recall_turbo` MCP tools). | **HIGH-VALUE ADDITION.** Research (`01-problem-mechanisms.md`) documents a 26–54% knowing-doing gap on pull-only recall; push via thin hooks calling `hived` closes it. |
| **Deterministic Pre-Tool Gate (Duplicate Acquisition + Hard Rules)** | Yes (`gate.py`: checks owned accounts/keys/subscriptions/domains/substitutes + `require` / `block_if_args` / `when_args` / `prior_call`). | **Partial Overlap** — HIVE MIND has Guard-Bee injection quarantine, `EnterpriseRole` RBAC, and `self_improve` GO-gates, but **no** general pre-tool asset-dedupe or structured CLI/MCP rule gate. | **HIGH-VALUE ADDITION.** Uniquely prevents duplicate accounts, API keys, cloud GPU rentals, and unapproved spend across sessions/platforms. |
| **Personal Non-Tool Asset Inventory** | Yes (`assets.yaml`: `hardware`, `networks`, `services`, `apps`, `accounts` with `key_ref` vault URIs, `subscriptions` with `covers`, `domains`, `substitute_for`). | **Partial Overlap** — Engrams can store facts, but lack typed asset schema (`service`, `key_ref`, `covers`, `substitute_for`) and deterministic lookup. | **ADD TYPED ASSET LAYER** backed by SQLite WAL + optional Obsidian YAML mirror under `vault.rs`. |
| **Retrieval Engine & Ranking** | SQLite FTS5 (`caps_fts`) + 2048-d MD5 `HashEmbedder` (`numpy` dense scan) + weighted RRF + 1-hop text-derived edges + optional LLM reranker (`rerank.py`). | **Superior** — `TurboIndex` (contiguous `f32`/`int8`/1-bit `u64` slab + HNSW + BM25+/phrases + 2-hop PPR/pheromone) + **Blood** native `ndjson-v1` (`8.77M ops/s` Hamming, `3.57M ops/s` int8 cosine, `0.73ms` rerank). | **REPLACE WITH CORTEX.** Eliminates `17s` cold rebuild, `numpy` dependency, and MD5 bag-of-words collisions; unlocks sub-ms hook latency. |
| **Secret / Credential Safety** | Single regex `SECRET` in `inventory.py:201` (blocks 40+ char base64-like strings, causing false positives on SHA-256/URLs, while missing percent-encoding, Stripe, JWT, URL `user:pass@`). | **Superior** — `credential_guard.rs` (two-tier patterns, iterative depth-4 percent-decode, fail-closed remainder redaction, `key_ref` URI enforcement). | **USE HIVE MIND `credential_guard.rs`.** Strictly stronger security with fewer false positives. |
| **Post-Tool Acquisition Learning** | `post_tool()` writes `learned.yaml` automatically after successful acquisition tool calls. | **Partial Overlap** — HIVE MIND has `Review Inbox` (`inbox.rs`), hysteresis tiers (`Temp→Perm`), and SQLite persistence, but no hook-driven acquisition capture. | **MERGE WITH INBOX + AUDIT.** Auto-record tentative acquisitions at `Short` + enqueue `Review Inbox` confirmation for vault `key_ref` binding. |
| **Enterprise RBAC, Multi-Tenancy & Tamper-Evident Audit** | None (single local `~/.preflight` directory, flat JSONL `usage.jsonl`). | **Superior** — Deny-by-default `route_required_permission()`, multi-tenant isolation, Ed25519 hash-chained `enterprise_audit_chain`, zero query-string tokens, `PrivacyTier::LocalOnly`. | **HIVE MIND WINS.** Enterprise governance applies automatically to every preflight decision and learned asset. |
| **MCP & Cross-Platform Surface** | Standalone 4-tool Python MCP server (`mcp_server.py` — broken on local `mcp` SDK) + Claude Code/Codex/Cursor/Hermes hook installers. | Unified TypeScript MCP server (`packages/hive-mcp`, 25+ tools) + `hive-sdk` + `hive-cli` + `hived` HTTP/WS daemon. | **UNIFY.** Add 3 MCP tools to `packages/hive-mcp` + thin zero-dependency POSIX/Node hook shims talking to local `hived`. |

---

## 3. Architectural Verdict: Native Rust + Blood Integration (NOT Python Vendoring)

**Decision:** Do **NOT** vendor `targets/preflight` (Python + `PyYAML` + `numpy` + `mcp` + duplicate SQLite `index.db` + vendored `_vendor/gateway`) into `Hive-Mind`. Instead, implement Preflight's three winning mechanisms (**Push Router**, **Deterministic Pre-Tool Gate**, **Post-Tool Acquisition Learner**) natively inside `crates/hive-core` + `crates/hive-node` + `blood/hive-blood-engine` + `packages/hive-{sdk,mcp,cli}`.

**Five Concrete Engineering Reasons:**
1. **Eliminates Runtime & Dependency Fragility (Observed):** Running `pytest` on this exact machine already failed on `mcp` SDK import drift (`ImportError: cannot import name 'Client' from 'mcp'`). Spawning a Python interpreter + importing `numpy` + `yaml` on every `UserPromptSubmit`/`PreToolUse` hook adds 150–400ms startup jitter per tool call and breaks across Python/venv upgrades. A thin curl/CLI shim calling resident `hived` executes in **< 5 ms** end-to-end.
2. **Eliminates Dual-Store Drift:** Vendoring Preflight creates a second SQLite database (`~/.preflight/cache/index.db`) plus unencrypted YAML state files (`~/.preflight/state/*.json`) disconnected from HIVE MIND's SQLite WAL, `TurboIndex`, `Review Inbox`, and Obsidian vault. Native integration gives **one source of truth** (SQLite WAL + bidirectional Obsidian YAML mirror).
3. **Sub-Millisecond Native + Blood Performance:** `TurboIndex` + `hive-blood-engine` (`0.155 ms` RPC round-trip, `0.73 ms` 1k-candidate hybrid rerank) replaces Preflight's `17s` cold rebuild and MD5 `HashEmbedder` with real incremental HNSW + BM25+ + graph expansion + Blood int8/binary acceleration.
4. **Unified Security, Privacy & Audit Posture:** Native routes automatically inherit HIVE MIND's `PrivacyTier::LocalOnly` default, `credential_guard.rs` percent-decode redaction, `compile_safe_regex` ReDoS limits, deny-by-default RBAC (`route_required_permission()`), multi-tenant isolation, and tamper-evident `enterprise_audit_chain`.
5. **Single MCP Server & Context Budget:** Merging `hive_preflight_route`, `hive_preflight_check`, and `hive_preflight_record` into `packages/hive-mcp` avoids running a second MCP process and prevents tool-space sprawl.

---

## 4. Concrete Bugs & Hardening Required Before Adopting Preflight Logic

Every item below was observed directly in `targets/preflight/preflight/preflight/*.py` and MUST be fixed during native Rust implementation:

| # | Severity | Observed Location | Defect / Vulnerability | Required Rust + Blood Hardening |
|---|---|---|---|---|
| **PF-1** | **CRITICAL** | `gate.py:21-24`, `146-152` | **Regex-only approval matching is trivially bypassed by negation & lacks scope binding.** `SPEND_APPROVAL` matches `"Do NOT consider this approved"` or `"the previous PR was approved"`; `APPROVAL` matches `"go ahead and check if we can delete X"`; `SEND_APPROVAL` matches `"don't send it"`. Furthermore, approving one $5 purchase approves *any* unrelated $5,000 purchase in the same turn. | Replace bare regexes with a **negation-aware parser + structured approval token** (checking clause-local negation windows `not|never|don't|do not|without|unless`), bind approvals to `(session_id, turn_sha256, action_kind, target_service, max_cost_usd)` with single-use nonce consumption, and require explicit GO + `cost_cap_usd` (aligned with `self_improve.rs`). |
| **PF-2** | **HIGH** | `hooks.py:224-233`, `test_preflight.py:182` | **Unconditional fail-open on `PreToolUse` security gate.** Any YAML syntax typo in `assets.yaml`/`rules.yaml` or corrupt cache silently disables **every** spend, delete, and duplicate-acquisition block with exit code `0`. | Split failure policy cleanly: **push (`route`) fails open** (missing hint must not block work), while **gate (`check`) fails CLOSED** on corrupt rules/config for `spend`, `destructive`, and `credential` rule classes (returning an actionable repair message naming the broken rule file/line). |
| **PF-3** | **HIGH** | `gate.py:92-97` | **Fragile URL host parsing & skipped URL check.** (a) `url` is ONLY inspected when `not target` — passing `{item: "pro", url: "https://app.pinecone.io/signup"}` completely bypasses URL matching! (b) String-splitting strips schemes naively (`user:pass@host`, IPv6, `https://pinecone.io?x=1` with no trailing slash, and `.co.uk` multi-part TLDs break matching). | Parse every URL argument with Rust's `url::Url::parse()` (already in `Cargo.toml`!), extract `host_str()` cleanly regardless of other args, strip userinfo/ports/query, and match registrable domain labels + aliases alongside all `TARGET_FIELDS`. |
| **PF-4** | **HIGH** | `gate.py:76-78`, `109-119` vs `router.py:109` | **Alias/substring collision & length inconsistency.** `router.py:109` requires `len(p) >= 3`, but `gate.py:_has_phrase` has **no** minimum length, so a 1–2 char alias or service (`"x"`, `"go"`, `"ai"`) falsely blocks unrelated tools. Conversely, `service` match splits on spaces only and misses hyphen/dot variants (`fly.io` vs `flyio`). | Enforce minimum normalized token length `>= 3` (unless exact canonical `service_id` match), maintain canonicalized service-slug normalization (`fly.io` ≡ `flyio` ≡ `fly-io`), and require explicit exact-match allowlists for short brand names (`x`, `aws`, `gcp`). |
| **PF-5** | **HIGH** | `gate.py:143,156` | **Unbounded user-supplied regex execution (ReDoS).** `when_args` and `block_if_args` execute arbitrary Python `re.search` patterns on arbitrary tool arguments (`Bash` commands, file bodies) with no size or backtracking bound. | Compile all rule patterns through HIVE MIND's existing `compile_safe_regex()` (`crates/hive-core/src/security.rs`, linear-time Rust `regex` crate + 512-byte pattern bound + 256 KiB NFA/DFA limit). |
| **PF-6** | **MEDIUM** | `hooks.py:51-54`, `inventory.py:194-196`, `cache.py:48-50` | **Concurrent file-write races.** Session state (`{safe}.json.tmp`), `learned.yaml.tmp`, and `items.json.tmp` all use fixed `.tmp` filenames without file locking; parallel tool calls race and raise `FileNotFoundError` or drop `calls[]` history (breaking `prior_call` rules). | Store all session turn state, `prior_call` ledgers, inventory items, and learned acquisitions inside HIVE MIND's transactional **SQLite WAL** database (atomic transactions, zero `.tmp` races). |
| **PF-7** | **MEDIUM** | `hooks.py:163-164` | **Naive failure-string heuristic suppresses legitimate learning.** `any(w in resp for w in ("error", "blocked", "denied", "failed"))` falsely treats `{"ok": true, "errors": [], "failed_count": 0}` as a failed call and skips recording a newly created account. | Parse structured JSON responses first (`ok == false`, non-empty `error`/`errors`, HTTP status `>= 400`, non-zero exit code) before falling back to negative text heuristics. |
| **PF-8** | **MEDIUM** | `inventory.py:201-205` | **Coarse `SECRET` regex causes false positives & misses obfuscated secrets.** `[A-Za-z0-9+/]{40,}={0,2}` rejects legitimate SHA-256 digests or long URLs while missing percent-encoded secrets, `ASIA...`, `whsec_`, `AIza`, `eyJ...` JWTs, and URL `user:pass@`. | Delegate 100% to `crates/hive-core/src/credential_guard.rs` plus strict `key_ref` URI scheme allowlist (`op://`, `bw://`, `vault://`, `infisical://`, `env://`). |
| **PF-9** | **MEDIUM** | `_vendor/gateway/textutil.py:53-77`, `rerank.py:46-75` | **MD5 hashed TF-IDF lacks semantic generalization & optional LLM reranker adds 6–25s latency + SSRF risk.** `openai_compat` calls `urllib.request.urlopen` on config URL without SSRF/pinned-IP checks. | Use HIVE MIND `TurboIndex` + Blood `ndjson-v1` (`< 2 ms` hybrid rerank) as the primary scorer; if an optional external reranker endpoint is ever enabled, enforce `PinnedOnlyResolver` (`egress.rs`) and strict `LocalOnly` opt-in. |
| **PF-10** | **LOW** | `platforms/README.md`, `hooks.py:189-215` | **Cross-platform hook asymmetry.** Cursor `beforeSubmitPrompt` cannot inject context (push unavailable; gate only), Codex hooks require manual `/hooks` trust and fail open on malformed stdout, and web clients (`claude.ai`/ChatGPT) have no hooks at all. | Keep push + gate consistent across surfaces: thin HTTP shims for Claude Code, Codex, Antigravity, Cursor (gate-only), and Hermes; plus `packages/hive-mcp` tools for hookless clients (`claude.ai`, ChatGPT, Claude Desktop). |

---

## 5. Phased Rust + Blood Integration Blueprint (Ready for Bill's GO)

### 5.1 Data Model (SQLite WAL + Optional Obsidian Vault YAML Mirror)
Add two idempotent tenant-scoped tables in `crates/hive-core/src/store.rs` (`v2.2.0_preflight`):
- **`cortex_inventory_assets`:** `(tenant_id, id, kind, name, service, desc, key_ref, aliases_json, covers_json, substitute_for_json, status, provenance_source, created_at, updated_at, PRIMARY KEY (tenant_id, id))`
  - `kind ∈ {hardware, network, service, app, account, subscription, domain, tool, skill}`.
  - `key_ref` validated against `^(op|bw|vault|infisical|env)://`; raw secret values rejected fail-closed by `credential_guard.rs`.
- **`cortex_preflight_rules`:** `(tenant_id, id, text, applies_to_json, check_json, fail_closed, enabled, created_at, updated_at, PRIMARY KEY (tenant_id, id))`
- **`cortex_preflight_sessions`:** `(tenant_id, session_id, turn_sha256, prompt_preview_redacted, prior_calls_json, approvals_json, updated_at, PRIMARY KEY (tenant_id, session_id))`
- Optional bidirectional YAML export/import in `vault/` (`inventory/assets.yaml`, `inventory/rules.yaml`) so Bill can still hand-edit plain YAML outside any single AI platform.

### 5.2 Frozen Proposed HTTP + RBAC Contract (Additive to `crates/hive-node/src/{cortex_api.rs,enterprise_api.rs}`)

| Method | Path | `EnterprisePermission` | Purpose |
|---|---|---|---|
| `POST` | `/v1/preflight/route` | `RecallRead` | Pre-turn push router: combines entity match (aliases/`covers`/`substitute_for`), `TurboIndex` + Blood hybrid rerank (per-kind quotas: `4 tools / 2 skills / 3 assets`), 1-hop capability graph + sibling-tool expansion, and governing rules → returns structured picks + rendered `<hive-preflight>` context block (under 1,200 tokens) and stores session turn hash. |
| `POST` | `/v1/preflight/check` | `EngramRead` | Deterministic pre-tool gate: (1) owned-asset duplicate acquisition check (using `url::Url` + canonical service slugs + `covers`/`substitute_for`), (2) ReDoS-safe rule evaluation (`block_if_args`, `when_args`, `prior_call`, negation-aware + scoped `approval`/`spend_approval`/`send_approval`), (3) audit-logged verdict `{ allowed, rule_id, fail_closed, reuse_asset?, key_ref?, message }`. |
| `POST` | `/v1/preflight/record` | `EngramWrite` | Post-tool acquisition learner & manual asset registration: parses structured tool response (fixing PF-7), rejects secret values via `credential_guard.rs`, inserts into `cortex_inventory_assets` + `TurboIndex` immediately, and enqueues a `Review Inbox` confirmation card so Bill can attach/verify `key_ref` without auto-promoting to `Perm`. |
| `GET` | `/v1/preflight/inventory` | `EngramRead` | Paginated, tenant-scoped list/filter of assets and rules (redacted via `credential_guard.rs`). |

### 5.3 Implementation Phases, Cost/ROI & Go-Live Gate

| Phase | Scope | Est. Effort | Cost / Risk Profile |
|---|---|---|---|
| **Phase P1 (Core Rust + Blood)** | `crates/hive-core/src/preflight/{mod,inventory,router,gate}.rs`, SQLite `v2.2.0_preflight`, 4 HTTP routes + RBAC mappings, Blood `rerank` integration, negation-aware approval tests + PF-1..PF-9 regression tests. | ~1 sprint (~600 LOC Rust, 0 new crates) | **$0 runtime API cost** (100% local Rust + Blood, `<2 ms` p95); strictly `LocalOnly`. |
| **Phase P2 (SDK, MCP & Vault Mirror)** | Add `preflightRoute`, `preflightCheck`, `preflightRecord` to `packages/hive-sdk`, 3 MCP tools to `packages/hive-mcp`, CLI `hive preflight route|check|add|import-yaml`, and Obsidian YAML sync in `vault/`. | ~0.5 sprint | Eliminates second MCP server; single typed contract. |
| **Phase P3 (Thin Platform Hook Shims — Awaiting Bill's GO)** | Zero-dependency POSIX/Node shims (`scripts/hooks/hive-preflight-hook.sh`) for Claude Code, Codex, Antigravity, Cursor (gate-only), and Hermes calling local `hived` (`127.0.0.1:7420`). | ~0.5 sprint | **ONE-WAY DOOR (First Go-Live):** Installing hooks into `~/.claude/settings.json`, `~/.codex/hooks.json`, or `~/.cursor/hooks.json` modifies host agent configs — **requires Bill's explicit GO** with dry-run plan + atomic backup + 1-command uninstall. |

- **Expected ROI:** Directly eliminates duplicate SaaS accounts, redundant API keys, and accidental metered cloud/GPU spend (research cites `$453/day` runaway metered API incident and 26–54% pull-only tool-recall misses) while cutting per-turn tool-schema context overhead by ~80% vs. native full tool listings — at **$0/month** marginal inference cost.
- **Go-Live Approval Gate:** Phases P1–P2 build, test, and benchmark safely inside this branch/sandbox. Phase P3 host hook installation remains gated behind **Bill's explicit GO** (per Bill's One-Way Door & PSI Quality-Gated Adoption rules).
