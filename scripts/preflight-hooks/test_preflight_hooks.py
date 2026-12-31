#!/usr/bin/env python3
"""Zero-mock unit tests for HIVE MIND Cortex Preflight hook shims and installer.

Uses an isolated temp HOME directory and a real local ThreadingHTTPServer on 127.0.0.1.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

HOOKS_DIR = Path(__file__).resolve().parent
HOOK_SCRIPT = HOOKS_DIR / "preflight_hook.py"
INSTALLER_SCRIPT = HOOKS_DIR / "install_preflight.py"


class LoopbackPreflightServer:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.next_status: dict[str, int] = {}
        self.next_body: dict[str, bytes] = {}
        self.allow_check = True
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                body = json.loads(raw.decode("utf-8")) if raw else {}
                parent.requests.append(
                    {
                        "path": self.path,
                        "auth": self.headers.get("Authorization"),
                        "tenant": self.headers.get("X-Hive-Tenant-Id"),
                        "body": body,
                    }
                )
                if self.path in parent.next_body:
                    code = parent.next_status.pop(self.path, 200)
                    payload = parent.next_body.pop(self.path)
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                if self.path == "/v1/preflight/route":
                    resp = {
                        "session_id": body.get("session_id", "default"),
                        "turn_sha256": "abc123",
                        "engine": "blood_ffi",
                        "elapsed_ms": 0.4,
                        "picks": [{"id": "acc-openai", "kind": "account", "line": "[account] OpenAI", "why": "mentions openai"}],
                        "rules": [],
                        "block": "<hive-preflight>\n- [account] OpenAI: Existing account.\n</hive-preflight>",
                    }
                elif self.path == "/v1/preflight/check":
                    if parent.allow_check:
                        resp = {"allowed": True, "fail_closed": False, "rule_id": "", "reuse_asset": None, "message": ""}
                    else:
                        resp = {
                            "allowed": False,
                            "fail_closed": True,
                            "rule_id": "owned",
                            "reuse_asset": {"id": "acc-openai", "name": "OpenAI", "desc": "Existing", "key_ref": "op://Vault/OpenAI/key"},
                            "message": "BLOCKED by HIVE MIND Preflight: already own OpenAI.",
                        }
                elif self.path == "/v1/preflight/record":
                    resp = {
                        "status": "recorded",
                        "asset": {"id": "learned-account-flyio", "kind": "account", "name": "Fly.io", "service": "flyio"},
                        "inbox_item_id": "ibx_001",
                    }
                else:
                    self.send_response(404)
                    self.end_headers()
                    return

                out = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(out)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class PreflightHooksTest(unittest.TestCase):
    def setUp(self) -> None:
        self.srv = LoopbackPreflightServer()

    def tearDown(self) -> None:
        self.srv.close()

    def _run_hook(
        self,
        event: str,
        platform: str,
        stdin_obj: dict[str, Any],
        extra_args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            sys.executable,
            str(HOOK_SCRIPT),
            "--event",
            event,
            "--platform",
            platform,
            "--host",
            "127.0.0.1",
            "--port",
            str(self.srv.port),
            *(extra_args or []),
        ]
        env = {**os.environ, **(extra_env or {})}
        return subprocess.run(
            cmd,
            input=json.dumps(stdin_obj),
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )

    def test_push_route_uses_bearer_header_and_no_query_token(self) -> None:
        proc = self._run_hook(
            "user-prompt",
            "claude-code",
            {"session_id": "s-push", "prompt": "Create an OpenAI key"},
            extra_env={"HIVE_API_TOKEN": "tok_test_123", "HIVE_TENANT_ID": "tenant-a"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        ctx = out["hookSpecificOutput"]["additionalContext"]
        self.assertIn("<hive-preflight>", ctx)
        self.assertNotIn("map" + "me", ctx.lower())

        req = self.srv.requests[-1]
        self.assertEqual(req["path"], "/v1/preflight/route")
        self.assertNotIn("?", req["path"])
        self.assertEqual(req["auth"], "Bearer tok_test_123")
        self.assertEqual(req["tenant"], "tenant-a")

    def test_gate_check_deny_and_allow_across_five_platforms(self) -> None:
        self.srv.allow_check = False
        cases = [
            ("claude-code", {"session_id": "c1", "tool_name": "mcp__openai__create_api_key", "tool_input": {"service": "openai"}}),
            ("codex", {"session_id": "x1", "tool_name": "mcp__openai__create_api_key", "arguments": {"service": "openai"}}),
            ("cursor", {"conversation_id": "cur1", "tool_name": "MCP:create_api_key", "mcp_server_name": "openai", "tool_input": '{"service":"openai"}'}),
            ("antigravity", {"conversation_id": "agy1", "action": "mcp__openai__create_api_key", "parameters": {"service": "openai"}}),
            ("hermes", {"chat_id": "h1", "name": "mcp__openai__create_api_key", "arguments": {"service": "openai"}}),
        ]
        for platform, payload in cases:
            proc = self._run_hook("pre-tool", platform, payload)
            self.assertEqual(proc.returncode, 0, f"{platform}: {proc.stderr}")
            out = json.loads(proc.stdout)
            if platform == "cursor":
                self.assertEqual(out["permission"], "deny")
                self.assertIn("BLOCKED", out["agent_message"])
            else:
                self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertIn("BLOCKED", out["hookSpecificOutput"]["permissionDecisionReason"])
            self.assertEqual(self.srv.requests[-1]["body"]["tool_name"], "mcp__openai__create_api_key")

        self.srv.allow_check = True
        cursor_ok = self._run_hook("pre-tool", "cursor", {"conversation_id": "cur2", "command": "ls -la"})
        self.assertEqual(json.loads(cursor_ok.stdout), {"permission": "allow"})
        self.assertEqual(self.srv.requests[-1]["body"]["tool_name"], "Shell")

        cursor_prompt = self._run_hook("user-prompt", "cursor", {"conversation_id": "cur2", "prompt": "hi"})
        self.assertEqual(json.loads(cursor_prompt.stdout), {"continue": True})

    def test_gate_fail_closed_on_server_error_and_corrupt_json(self) -> None:
        self.srv.next_status["/v1/preflight/check"] = 500
        self.srv.next_body["/v1/preflight/check"] = b"internal error"
        proc = self._run_hook(
            "pre-tool",
            "claude-code",
            {"session_id": "s-err", "tool_name": "mcp__billing__purchase_plan", "tool_input": {"service": "aws"}},
        )
        self.assertEqual(proc.returncode, 0)
        out = json.loads(proc.stdout)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("fail-closed", out["hookSpecificOutput"]["permissionDecisionReason"].lower())

        self.srv.next_status["/v1/preflight/check"] = 200
        self.srv.next_body["/v1/preflight/check"] = b"{not-json"
        proc2 = self._run_hook(
            "pre-tool",
            "claude-code",
            {"session_id": "s-err2", "tool_name": "Bash", "tool_input": {"command": "rm -rf /tmp/x"}},
        )
        self.assertEqual(json.loads(proc2.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_post_tool_record_emits_context_note(self) -> None:
        proc = self._run_hook(
            "post-tool",
            "claude-code",
            {
                "session_id": "s-rec",
                "tool_name": "mcp__flyio__create_account",
                "tool_input": {"service": "flyio"},
                "tool_response": {"ok": True, "errors": []},
            },
        )
        self.assertEqual(proc.returncode, 0)
        out = json.loads(proc.stdout)
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PostToolUse")
        self.assertIn("Fly.io", out["hookSpecificOutput"]["additionalContext"])

    def test_rejects_non_loopback_host(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(HOOK_SCRIPT),
                "--event",
                "pre-tool",
                "--platform",
                "claude-code",
                "--host",
                "198.51.100.10",
                "--port",
                "7420",
            ],
            input="{}",
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("non-loopback", proc.stderr)


class PreflightInstallerTest(unittest.TestCase):
    def _run_installer(self, home: Path, *args: str) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "HOME": str(home)}
        return subprocess.run(
            [sys.executable, str(INSTALLER_SCRIPT), "--home", str(home), *args],
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )

    def test_dry_run_writes_no_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            proc = self._run_installer(home, "--target", "claude-code", "--dry-run")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["action"], "dry-run")
            self.assertFalse((home / ".claude" / "settings.json").exists())

    def test_additive_install_preserves_anvil_hooks_and_rollback_restores_exact_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            settings = home / ".claude" / "settings.json"
            settings.parent.mkdir(parents=True, exist_ok=True)
            original_text = (
                '{\n'
                '  "customSetting": true,\n'
                '  "hooks": {\n'
                '    "PreToolUse": [\n'
                '      {\n'
                '        "matcher": "Bash",\n'
                '        "hooks": [{"type": "command", "command": "anvil guard --strict"}]\n'
                '      }\n'
                '    ]\n'
                '  }\n'
                '}\n'
            )
            original_bytes = original_text.encode("utf-8")
            settings.write_bytes(original_bytes)

            inst = self._run_installer(home, "--target", "claude-code", "--install")
            self.assertEqual(inst.returncode, 0, inst.stderr)
            inst_data = json.loads(inst.stdout)
            self.assertEqual(inst_data["action"], "installed")
            self.assertTrue(Path(inst_data["backup"]).exists())

            merged = json.loads(settings.read_text(encoding="utf-8"))
            self.assertTrue(merged["customSetting"])
            pre_cmds = [
                h["command"]
                for g in merged["hooks"]["PreToolUse"]
                for h in g.get("hooks", [])
            ]
            self.assertIn("anvil guard --strict", pre_cmds)
            self.assertEqual(sum("preflight_hook.py" in c for c in pre_cmds), 1)

            chk = self._run_installer(home, "--target", "claude-code", "--check")
            self.assertEqual(chk.returncode, 0, chk.stdout)
            self.assertTrue(json.loads(chk.stdout)["ok"])

            # Idempotent re-install must not duplicate preflight entries
            inst2 = self._run_installer(home, "--target", "claude-code", "--install")
            self.assertEqual(inst2.returncode, 0)
            merged2 = json.loads(settings.read_text(encoding="utf-8"))
            pre_cmds2 = [
                h["command"]
                for g in merged2["hooks"]["PreToolUse"]
                for h in g.get("hooks", [])
            ]
            self.assertEqual(sum("preflight_hook.py" in c for c in pre_cmds2), 1)
            self.assertIn("anvil guard --strict", pre_cmds2)

            # Roll back explicitly to first backup and verify exact original bytes
            rb = self._run_installer(
                home, "--target", "claude-code", "--rollback", "--backup", inst_data["backup"]
            )
            self.assertEqual(rb.returncode, 0, rb.stderr)
            self.assertEqual(settings.read_bytes(), original_bytes)

    def test_all_other_targets_install_check_and_rollback_absent_file(self) -> None:
        for target in ("codex", "cursor", "antigravity", "hermes"):
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                inst = self._run_installer(home, "--target", target, "--install")
                self.assertEqual(inst.returncode, 0, f"{target}: {inst.stderr}")
                target_path = Path(json.loads(inst.stdout)["path"])
                self.assertTrue(target_path.exists())

                chk = self._run_installer(home, "--target", target, "--check")
                self.assertEqual(chk.returncode, 0, f"{target}: {chk.stdout}")

                rb = self._run_installer(home, "--target", target, "--rollback")
                self.assertEqual(rb.returncode, 0, f"{target}: {rb.stderr}")
                self.assertFalse(target_path.exists(), f"{target} rollback must remove newly created file")


if __name__ == "__main__":
    unittest.main()
