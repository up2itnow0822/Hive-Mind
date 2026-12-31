#!/usr/bin/env python3
"""Additive, backup-safe 1-command installer for HIVE MIND Cortex Preflight host hooks.

Supports `--target claude-code|codex|cursor|antigravity|hermes` with:
  --dry-run   print exact planned changes without modifying any files
  --install   write timestamped backup, additively merge Preflight hooks (preserving Anvil/user hooks)
  --rollback  restore exact bytes from the latest timestamped backup (or remove newly created file)
  --check     verify Preflight hooks are installed and healthy
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HOOK_MARKER = "preflight_hook.py"
NEW_FILE_SENTINEL = b"__HIVE_PREFLIGHT_FILE_ABSENT__\n"
TARGETS = ("claude-code", "codex", "cursor", "antigravity", "hermes")

STANDARD_EVENTS = (
    ("SessionStart", "session-start", None),
    ("UserPromptSubmit", "user-prompt", None),
    ("PreToolUse", "pre-tool", "*"),
    ("PostToolUse", "post-tool", "*"),
)


def hook_script_path() -> Path:
    return Path(__file__).resolve().parent / "preflight_hook.py"


def resolve_target_path(target: str, home_dir: Path, explicit_settings: str | None) -> Path:
    if explicit_settings:
        return Path(explicit_settings).expanduser()
    mapping = {
        "claude-code": home_dir / ".claude" / "settings.json",
        "codex": home_dir / ".codex" / "hooks.json",
        "cursor": home_dir / ".cursor" / "hooks.json",
        "antigravity": home_dir / ".gemini" / "config" / "hooks.json",
        "hermes": home_dir / ".hermes" / "hooks.json",
    }
    return mapping[target]


def is_preflight_command(cmd: object) -> bool:
    return HOOK_MARKER in str(cmd)


def build_command(event: str, target: str, port: int) -> str:
    script = hook_script_path()
    return f'"{sys.executable}" "{script}" --event {event} --platform {target} --port {port}'


def read_json_or_empty(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    raw = path.read_text(encoding="utf-8")
    if not raw.strip():
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"config file {path} must contain a JSON object")
    return parsed


def strip_our_groups(groups: list[Any]) -> list[Any]:
    kept: list[Any] = []
    for grp in groups or []:
        if not isinstance(grp, dict):
            kept.append(grp)
            continue
        hooks = [h for h in grp.get("hooks", []) if not is_preflight_command(h.get("command", ""))]
        if hooks:
            kept.append({**grp, "hooks": hooks})
    return kept


def build_updated_config(target: str, current: dict[str, Any], port: int) -> dict[str, Any]:
    updated = json.loads(json.dumps(current))
    if target == "cursor":
        updated.setdefault("version", 1)
        hooks = updated.setdefault("hooks", {})
        for ev in ("preToolUse", "beforeMCPExecution", "beforeShellExecution"):
            entries = [h for h in hooks.get(ev, []) if not is_preflight_command(h.get("command", ""))]
            entries.append({"command": build_command("pre-tool", target, port)})
            hooks[ev] = entries
        for ev, hook_ev in (("postToolUse", "post-tool"), ("beforeSubmitPrompt", "user-prompt")):
            entries = [h for h in hooks.get(ev, []) if not is_preflight_command(h.get("command", ""))]
            entries.append({"command": build_command(hook_ev, target, port)})
            hooks[ev] = entries
        return updated

    hooks = updated.setdefault("hooks", {})
    for ev_name, hook_ev, matcher in STANDARD_EVENTS:
        groups = strip_our_groups(hooks.get(ev_name, []))
        entry: dict[str, Any] = {
            "hooks": [
                {
                    "type": "command",
                    "command": build_command(hook_ev, target, port),
                    "timeout": 15,
                }
            ]
        }
        if matcher:
            entry = {"matcher": ".*" if target == "codex" else matcher, **entry}
        groups.append(entry)
        hooks[ev_name] = groups
    return updated


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def latest_backup_for(path: Path) -> Path | None:
    if not path.parent.exists():
        return None
    prefix = f"{path.name}.hive-preflight.bak-"
    cands = sorted(
        p for p in path.parent.iterdir() if p.is_file() and p.name.startswith(prefix)
    )
    return cands[-1] if cands else None


def create_backup(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d%H%M%S", time.gmtime())
    bak = path.with_name(f"{path.name}.hive-preflight.bak-{stamp}-{os.getpid()}")
    counter = 1
    while bak.exists():
        bak = path.with_name(f"{path.name}.hive-preflight.bak-{stamp}-{os.getpid()}-{counter}")
        counter += 1
    original = path.read_bytes() if path.exists() else NEW_FILE_SENTINEL
    atomic_write_bytes(bak, original)
    return bak


def do_install(target: str, path: Path, port: int, dry_run: bool) -> dict[str, Any]:
    current = read_json_or_empty(path)
    updated = build_updated_config(target, current, port)
    rendered = (json.dumps(updated, indent=2) + "\n").encode("utf-8")
    if dry_run:
        return {
            "action": "dry-run",
            "target": target,
            "path": str(path),
            "file_exists": path.exists(),
            "planned_config": updated,
        }
    backup_path = create_backup(path)
    atomic_write_bytes(path, rendered)
    return {
        "action": "installed",
        "target": target,
        "path": str(path),
        "backup": str(backup_path),
    }


def do_rollback(target: str, path: Path, explicit_backup: str | None) -> dict[str, Any]:
    bak = Path(explicit_backup).expanduser() if explicit_backup else latest_backup_for(path)
    if bak is None or not bak.exists():
        raise FileNotFoundError(f"no HIVE MIND Preflight backup found for {path}")
    raw = bak.read_bytes()
    if raw == NEW_FILE_SENTINEL:
        if path.exists():
            path.unlink()
        return {
            "action": "rolled-back",
            "target": target,
            "path": str(path),
            "restored_from": str(bak),
            "removed_created_file": True,
        }
    atomic_write_bytes(path, raw)
    return {
        "action": "rolled-back",
        "target": target,
        "path": str(path),
        "restored_from": str(bak),
        "removed_created_file": False,
    }


def do_check(target: str, path: Path) -> dict[str, Any]:
    script = hook_script_path()
    if not path.exists():
        return {"ok": False, "target": target, "path": str(path), "missing": ["config file"]}
    data = read_json_or_empty(path)
    hooks = data.get("hooks", {})
    missing: list[str] = []
    if target == "cursor":
        expected = ("preToolUse", "beforeMCPExecution", "beforeShellExecution", "postToolUse", "beforeSubmitPrompt")
        for ev in expected:
            entries = hooks.get(ev, [])
            if not any(is_preflight_command(h.get("command", "")) for h in entries if isinstance(h, dict)):
                missing.append(ev)
    else:
        for ev_name, _, _ in STANDARD_EVENTS:
            groups = hooks.get(ev_name, [])
            found = any(
                is_preflight_command(h.get("command", ""))
                for g in groups
                if isinstance(g, dict)
                for h in g.get("hooks", [])
                if isinstance(h, dict)
            )
            if not found:
                missing.append(ev_name)
    if not script.exists():
        missing.append(str(script))
    return {"ok": len(missing) == 0, "target": target, "path": str(path), "missing": missing}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HIVE MIND Cortex Preflight hook installer")
    parser.add_argument("--target", required=True, choices=TARGETS)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--install", action="store_true")
    mode.add_argument("--rollback", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--port", type=int, default=7420)
    parser.add_argument("--home", default=None, help="Override HOME directory (for isolated testing)")
    parser.add_argument("--settings", default=None, help="Explicit config file path")
    parser.add_argument("--backup", default=None, help="Explicit backup file for --rollback")
    args = parser.parse_args(argv)

    home_dir = Path(args.home).expanduser() if args.home else Path(os.environ.get("HOME", str(Path.home()))).expanduser()
    target_path = resolve_target_path(args.target, home_dir, args.settings)

    if args.dry_run:
        res = do_install(args.target, target_path, args.port, dry_run=True)
        print(json.dumps(res, indent=2))
        return 0
    if args.install:
        res = do_install(args.target, target_path, args.port, dry_run=False)
        print(json.dumps(res, indent=2))
        return 0
    if args.rollback:
        res = do_rollback(args.target, target_path, args.backup)
        print(json.dumps(res, indent=2))
        return 0
    if args.check:
        res = do_check(args.target, target_path)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
