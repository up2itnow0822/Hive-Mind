# HIVE MIND Cortex Preflight — Host Hook Shims & Installer

Zero-dependency local hook shims connecting **Claude Code**, **Codex CLI**, **Cursor**, **Antigravity**, and **Hermes** to the native Rust + Blood `hived` Preflight daemon (`127.0.0.1:7420`).

> **Host Installation Gate:** Running `--install` modifies your local agent settings file (`~/.claude/settings.json`, `~/.codex/hooks.json`, `~/.cursor/hooks.json`, `~/.gemini/config/hooks.json`, or `~/.hermes/hooks.json`). Always preview with `--dry-run` first and confirm before applying.

## Quick Start

1. Preview planned changes without writing any files:
   ```bash
   python3 scripts/preflight-hooks/install_preflight.py --target claude-code --dry-run
   ```
2. Install additively (creates a timestamped backup and preserves all existing Anvil and custom hooks):
   ```bash
   python3 scripts/preflight-hooks/install_preflight.py --target claude-code --install
   ```
3. Verify the installation:
   ```bash
   python3 scripts/preflight-hooks/install_preflight.py --target claude-code --check
   ```
4. Roll back to the exact original bytes at any time:
   ```bash
   python3 scripts/preflight-hooks/install_preflight.py --target claude-code --rollback
   ```

## Supported Targets (`--target`)

| Target | Default Config Path | Push (`<hive-preflight>`) | Pre-Tool Gate | Post-Tool Record |
|---|---|---|---|---|
| `claude-code` | `~/.claude/settings.json` | Yes | Yes | Yes |
| `codex` | `~/.codex/hooks.json` | Yes | Yes | Yes |
| `cursor` | `~/.cursor/hooks.json` | Prompt capture only | Yes | Yes |
| `antigravity` | `~/.gemini/config/hooks.json` | Yes | Yes | Yes |
| `hermes` | `~/.hermes/hooks.json` | Yes | Yes | Yes |

## Security & Failure Policy

- **Loopback only:** `preflight_hook.py` refuses any host outside `127.0.0.1`, `localhost`, or `::1`.
- **Header-only auth:** Optional `HIVE_API_TOKEN` is sent exclusively in the `Authorization: Bearer <token>` header — never in URL query strings.
- **Split failure policy (PF-2):**
  - `user-prompt` (push) and `post-tool` (record) fail open so a missing hint never stalls work.
  - `pre-tool` (gate) fails **closed** when `hived` returns an HTTP error or malformed payload on critical spend, destructive, or acquisition tools (and can fail closed when offline via `--fail-closed-offline` or `HIVE_PREFLIGHT_FAIL_CLOSED_OFFLINE=1`).

## Running Verification Tests

```bash
python3 -m unittest scripts/preflight-hooks/test_preflight_hooks.py -v
```
