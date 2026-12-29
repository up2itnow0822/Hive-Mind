# Anvil Quality, Security & UAT Audit Guide for HIVE MIND

> **CRITICAL BINARY WARNING:**
> - **ALWAYS** invoke `/Users/billwilson/projects/hive-cortex-work/Anvil/bin/anvil` (Anvil `1.8.0`, Python 3.9+/3.14 engineering harness).
> - **NEVER** run `/Users/billwilson/.foundry/bin/anvil` (that is Ethereum Foundry's local testnet binary!).

---

## 1. Quick-Start Environment Setup

```bash
export ANVIL="/Users/billwilson/projects/hive-cortex-work/Anvil/bin/anvil"
export HIVE="/Users/billwilson/projects/hive-cortex-work/Hive-Mind"
export ANVIL_DATA="/Users/billwilson/projects/hive-cortex-work/.anvil-data"
mkdir -p "$ANVIL_DATA"
```

Passing `--data-dir "$ANVIL_DATA"` isolates all SQLite WAL + FTS5 receipts, UAT state, and handoffs to this workspace without polluting `~/.local/share/anvil`.

> **SHA-256 Git Compatibility (Verified):** Anvil `1.8.0` supports Git SHA-256 object format repositories (confirmed in `Anvil/WORKFLOW.md` v1.8 verification and verified live on `Hive-Mind`).

---

## 2. Exact Runnable Audit Commands for `critic`

### 2.1 Sanity & Harness Health (`doctor`)
Verifies Anvil's own installation, manifests, minimal-PATH execution, and SQLite health:
```bash
"$ANVIL" doctor --cwd "$HIVE" --data-dir "$ANVIL_DATA"
```
- **Checks:** Distribution integrity, plugin manifest validation, minimal-PATH execution, SQLite state health.
- **Expected:** `"status": "pass"`, exit code `0`.

### 2.2 Structural Repo Map & DOX Chain (`map`)
Generates a PageRank-ordered structural map, import hubs, and active DOX `AGENTS.md` chain:
```bash
"$ANVIL" map --cwd "$HIVE" --data-dir "$ANVIL_DATA" --max-files 40
# Focus on a subsystem without distorting global PageRank:
"$ANVIL" map --cwd "$HIVE" --data-dir "$ANVIL_DATA" --focus "crates/hive-core"
```
- **Checks:** File LOC, PageRank centrality, symbol inventory, local import graph, active DOX chain (`AGENTS.md`).

### 2.3 Adaptive Change Scope Classifier (`state classify`)
Classifies touched files and added/deleted LOC into `Tiny | Standard | Full` track (respects SHA-256 Git index, staged/unstaged moves, and untracked files):
```bash
"$ANVIL" state classify --cwd "$HIVE" --data-dir "$ANVIL_DATA" \
  --task "HIVE MIND Cortex: Barnes-Hut graph, Obsidian vault sync, inbox, serendipity, turbo recall, Blood accelerator"
```

### 2.4 Anti-Bloat & Maintainability Quality Gate (`quality`)
Runs Anvil's Boy-Scout diff-ratcheted or full-repo quality engine (`server/engines/quality.py`, `quality_ast.py`, `quality_adapters.py`):
```bash
# Diff-ratcheted against main (blocks regressions on newly added/modified files):
"$ANVIL" quality --cwd "$HIVE" --data-dir "$ANVIL_DATA" --scope diff --base-ref main

# Full repository scan (reports blocking findings + legacy debt):
"$ANVIL" quality --cwd "$HIVE" --data-dir "$ANVIL_DATA" --scope full
```
- **What it checks:**
  - Source file extensions scanned: `.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.mts`, `.cts`, `.go`, `.rs`.
  - **File LOC budget** (`file-loc`, `maxNewFileLoc`), cyclomatic complexity, nesting depth, parameter count.
  - **Clone detection** (`detect_clones`, min 8 lines).
  - **Import cycle detection** (`detect_import_cycles`).
  - **Net-new mocks prohibition** (`net-new-mocks`, severity `high` — enforces zero-mock testing against real implementations).
  - **DOX drift** (`check_dox_drift`).
  - **Tier 1 linters (auto-merged when installed & configured):** `ruff`, `pyright`, `biome`, `eslint`, `tsc`. Fails closed if an applicable Tier 1 analyzer runs incompletely.
- **Exit code:** `0` on `pass`/`warn`, `1` on `fail` (`blocking_high > 0`) or `error`.

### 2.5 Static Security & Agentic Surface Gate (`security`)
Runs Anvil's OWASP 2025 / ASVS / Agentic static scanner (`server/engines/security.py`, `security_ast.py`, `tier1_adapters.py`):
```bash
"$ANVIL" security --cwd "$HIVE" --data-dir "$ANVIL_DATA"
# Tier 0 only (if skipping optional external scanners):
"$ANVIL" security --cwd "$HIVE" --data-dir "$ANVIL_DATA" --no-tier1
```
- **What it checks:**
  - Extensions: `.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.go`, `.rs`, `.sh`, `.yml`, `.yaml`, `.json`, `.toml`, `.md`, `.env`.
  - **Hardcoded secrets** (`secret:*`, prefix + Shannon entropy, severity `critical`).
  - **Text/AST injection sinks:** `xss-innerhtml` (`innerHTML`/`outerHTML`/`dangerouslySetInnerHTML`/`document.write`), `js-dynamic-eval` (`eval`/`new Function`), `js-child-process-exec` (interpolated shell strings), `js-sql-template-literal` (`critical`), `path-traversal-req`, `tls-verify-disabled`, `shell-pipe-install`.
  - **Dependency / slopsquatting checks** (`scan_dependencies`).
  - **Agentic / MCP / skill poisoning checks** (`scan_agentic_surface`).
  - **Tier 1 scanners (auto-merged when installed):** `bandit`, `shellcheck`, etc.
- **Exit code:** `0` on `pass`/`warn`, `1` on `fail` (`critical + high > 0`) or `error`.

### 2.6 Mechanically Enforced Black-Box UAT (`uat`)
Captures tamper-evident CLI and HTTP evidence pinned to Git HEAD, refusing stale pre-fix or external evidence (`server/engines/uat_ledger.py`):
```bash
# 1. Initialize UAT ledger for the Cortex journeys:
"$ANVIL" uat init --cwd "$HIVE" --data-dir "$ANVIL_DATA" \
  --title "HIVE MIND Cortex UAT" \
  --journeys "Cortex Graph & Barnes-Hut Layout" "Obsidian Vault Sync & Canvas/Bases" "Review Inbox & Serendipity" "Turbo Recall & Blood Accelerator" "Enterprise RBAC & Tenant Isolation"

# 2. Capture live CLI evidence (example: cargo test & hive-bench):
"$ANVIL" uat capture_cli --cwd "$HIVE" --data-dir "$ANVIL_DATA" \
  --name "cargo-workspace-tests" --cmd-args -- cargo test --workspace

# 3. Capture live HTTP evidence against running hived (NEVER use query-string tokens; use --headers JSON):
"$ANVIL" uat capture_http --cwd "$HIVE" --data-dir "$ANVIL_DATA" \
  --name "blood-status" --url "http://127.0.0.1:7420/v1/blood/status" --method GET

"$ANVIL" uat capture_http --cwd "$HIVE" --data-dir "$ANVIL_DATA" \
  --name "turbo-recall" --url "http://127.0.0.1:7420/v1/recall/turbo" --method POST \
  --headers '{"Content-Type":"application/json"}' \
  --body '{"query_text":"cortex graph","top_k":5}'

# 4. Record check linked to captured evidence path (must be repo-relative under uat/):
"$ANVIL" uat record_check --cwd "$HIVE" --data-dir "$ANVIL_DATA" \
  --check-id "UAT-BLOOD-01" --journey "Turbo Recall & Blood Accelerator" \
  --outcome PASS --evidence-path "uat/captures/http/blood-status.json" \
  --summary "GET /v1/blood/status returned HTTP 200 with valid accelerator schema"

# 5. If a defect is found and fixed, record_fix invalidates stale pre-fix evidence:
"$ANVIL" uat record_fix --cwd "$HIVE" --data-dir "$ANVIL_DATA" \
  --check-id "UAT-BLOOD-01" --description "Fixed fallback reason serialization"

# 6. Finalize (writes uat/UAT-LOG.md + receipt) or Revalidate (read-only check):
"$ANVIL" uat finalize --cwd "$HIVE" --data-dir "$ANVIL_DATA"
"$ANVIL" uat revalidate --cwd "$HIVE" --data-dir "$ANVIL_DATA"
```
> **Note:** Remember NOT to commit temporary `uat/` capture directories to Git unless explicitly required by the release checklist (keep the working tree clean before `ship preflight`).

### 2.7 Code-Truth Documentation & Marketing Claim Audit (`market audit`)
Checks README/docs against source code for unverified CLI flags, version drift, broken local Markdown links, HTML metadata, and AI slop phrases:
```bash
"$ANVIL" market audit --cwd "$HIVE" --data-dir "$ANVIL_DATA"
```

### 2.8 Clean-Room Ship Preflight & Source Identity (`ship`)
Verifies Git HEAD/tree SHA-256 identity, SemVer sync across `Cargo.toml` + `package.json`, quality/security/UAT receipts, and runs clean-room smoke tests on committed Git HEAD only:
```bash
# Read-only SemVer check across manifests:
"$ANVIL" ship version_sync --cwd "$HIVE" --data-dir "$ANVIL_DATA"

# Verify committed source tree identity (SHA-256 supported):
"$ANVIL" ship review_scope --cwd "$HIVE" --data-dir "$ANVIL_DATA"

# Run full preflight (pass --allow-dirty during pre-commit WIP checks):
"$ANVIL" ship preflight --cwd "$HIVE" --data-dir "$ANVIL_DATA" --allow-dirty

# Clean-room smoke on committed HEAD (materializes committed tree in /tmp and runs command):
"$ANVIL" ship clean_room_smoke --cwd "$HIVE" --data-dir "$ANVIL_DATA" --timeout 180 \
  --smoke-cmd -- cargo test --workspace
```

---

## 3. Recommended `critic` Gate Sequence (Wave 3)

1. Run native HIVE MIND verification gates first (`AGENTS.md`):
   `cargo test --workspace && cargo build --workspace && pnpm install --frozen-lockfile && pnpm -r build && pnpm -r test && cargo run --release -p hive-bench && pnpm hive demo`
2. Run `"$ANVIL" quality --cwd "$HIVE" --data-dir "$ANVIL_DATA" --scope diff --base-ref main` → require **0 blocking high findings**, **0 net-new mocks**.
3. Run `"$ANVIL" security --cwd "$HIVE" --data-dir "$ANVIL_DATA"` → require **0 net-new critical/high findings** (zero `xss-innerhtml`, zero `secret:*`, zero `js-sql-template-literal`). *Baseline note (`v2.0.2` HEAD `25f0b4a`):* `anvil security` flags 2 pre-existing synthetic test-fixture literals in `crates/hive-bench/src/commercial_bench.rs:1908-1909` (`secret:openai_key`, `secret:private_key`); verify 0 findings outside that baseline.
4. Run live black-box HTTP UAT captures (`uat capture_http`) against `hived` covering all 10 new endpoints in both local-unauth and `--enterprise-auth` modes (verifying `401` on query-string tokens, `403` on unauthorized RBAC roles, `404` on cross-tenant IDs, and `200` on valid Bearer tokens).
5. Run `"$ANVIL" market audit --cwd "$HIVE" --data-dir "$ANVIL_DATA"` → verify zero broken local links and zero `MapMe`/`mapme` branding leaks.
6. Run `"$ANVIL" ship preflight --cwd "$HIVE" --data-dir "$ANVIL_DATA"` on the clean committed branch.
