#!/usr/bin/env python3
"""Thin, zero-dependency HIVE MIND Cortex Preflight hook shim.

Speaks loopback-only HTTP to local `hived` (`/v1/preflight/{route,check,record}`),
passing optional Bearer credentials strictly via the `Authorization` header (never query strings).
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
from typing import Any

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
CRITICAL_TOOL_HINTS = (
    "bash",
    "shell",
    "exec",
    "purchase",
    "buy",
    "checkout",
    "subscribe",
    "upgrade",
    "rent",
    "register_domain",
    "create_account",
    "signup",
    "create_api_key",
    "delete",
    "destroy",
    "drop",
    "send",
    "pay",
    "transfer",
)


def is_critical_tool(tool_name: str) -> bool:
    low = tool_name.strip().lower()
    return any(hint in low for hint in CRITICAL_TOOL_HINTS)


def normalize_input(platform: str, event: str, raw: dict[str, Any]) -> dict[str, Any]:
    session_id = (
        raw.get("session_id")
        or raw.get("conversation_id")
        or raw.get("generation_id")
        or raw.get("chat_id")
        or "default"
    )
    prompt = raw.get("prompt") or raw.get("user_message") or raw.get("message") or ""
    tool_name = raw.get("tool_name") or raw.get("action") or raw.get("name") or ""
    arguments = raw.get("tool_input")
    if arguments is None:
        arguments = raw.get("arguments")
    if arguments is None:
        arguments = raw.get("parameters")
    if arguments is None:
        arguments = {}

    if platform == "cursor":
        if not tool_name and "command" in raw:
            tool_name = "Shell"
            arguments = {"command": raw["command"]}
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except json.JSONDecodeError:
                arguments = {"input": arguments}
        srv = raw.get("mcp_server_name")
        if srv and tool_name and not str(tool_name).startswith("mcp__"):
            clean = str(tool_name)
            if clean.startswith("MCP:"):
                clean = clean[4:]
            tool_name = f"mcp__{srv}__{clean}"
    elif not isinstance(arguments, dict):
        arguments = {"input": arguments}

    tool_response = raw.get("tool_response")
    if tool_response is None:
        tool_response = raw.get("result")
    if tool_response is None:
        tool_response = raw.get("output")

    return {
        "session_id": str(session_id),
        "prompt": str(prompt),
        "tool_name": str(tool_name),
        "arguments": arguments if isinstance(arguments, dict) else {"input": arguments},
        "tool_response": tool_response,
        "event": event,
    }


class LoopbackHttpError(Exception):
    def __init__(self, code: int, body: str) -> None:
        super().__init__(f"HTTP {code}: {body[:120]}")
        self.code = code


def post_json(
    host: str,
    port: int,
    path: str,
    payload: dict[str, Any],
    timeout_s: float,
    token: str | None,
    tenant_id: str | None,
) -> tuple[int, dict[str, Any]]:
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"refused non-loopback host '{host}'; only loopback is permitted")
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if tenant_id:
        headers["X-Hive-Tenant-Id"] = tenant_id
    conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        if resp.status >= 400:
            raise LoopbackHttpError(resp.status, raw)
        return resp.status, json.loads(raw)
    finally:
        conn.close()


def format_output(platform: str, event: str, payload: dict[str, Any] | None) -> dict[str, Any] | None:
    if platform == "cursor":
        if event == "user-prompt":
            return {"continue": True}
        if event == "pre-tool":
            if payload and not payload.get("allowed", True):
                msg = str(payload.get("message") or "Blocked by HIVE MIND Preflight.")
                return {"permission": "deny", "agent_message": msg, "user_message": msg}
            return {"permission": "allow"}
        return {}

    if payload is None:
        return None
    if event == "session-start":
        note = str(payload.get("note") or "")
        if not note:
            return None
        return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": note}}
    if event == "user-prompt":
        block = str(payload.get("block") or "")
        if not block:
            return None
        return {"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": block}}
    if event == "pre-tool":
        if payload.get("allowed", True):
            return None
        msg = str(payload.get("message") or "Blocked by HIVE MIND Preflight.")
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": msg,
            }
        }
    if event == "post-tool":
        if payload.get("status") != "recorded":
            return None
        asset = payload.get("asset") or {}
        name = asset.get("name") or asset.get("service") or "asset"
        kind = asset.get("kind") or "asset"
        note = (
            f"HIVE MIND Preflight recorded this new {kind} ({name}) in your inventory. "
            "Store any secret in a vault and attach only its key_ref via Review Inbox."
        )
        return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": note}}
    return None


def handle_event(
    event: str,
    platform: str,
    raw_event: dict[str, Any],
    host: str,
    port: int,
    timeout_s: float,
    token: str | None,
    tenant_id: str | None,
    fail_closed_offline: bool,
) -> dict[str, Any] | None:
    if host not in LOOPBACK_HOSTS:
        msg = f"BLOCKED fail-closed by HIVE MIND Preflight: non-loopback host '{host}' rejected."
        if event == "pre-tool":
            return format_output(platform, event, {"allowed": False, "message": msg})
        raise ValueError(msg)

    norm = normalize_input(platform, event, raw_event)

    if event == "session-start":
        note = (
            "HIVE MIND Cortex Preflight is active. Each prompt may include a <hive-preflight> "
            "block of owned tools, assets, and rules: reuse existing capabilities and follow "
            "every governing rule."
        )
        return format_output(platform, event, {"note": note})

    if event == "user-prompt":
        if not norm["prompt"].strip():
            return format_output(platform, event, None)
        try:
            _, data = post_json(
                host,
                port,
                "/v1/preflight/route",
                {"session_id": norm["session_id"], "message": norm["prompt"], "budget": 14},
                timeout_s,
                token,
                tenant_id,
            )
            return format_output(platform, event, data)
        except Exception:
            return format_output(platform, event, None)

    if event == "pre-tool":
        try:
            _, data = post_json(
                host,
                port,
                "/v1/preflight/check",
                {
                    "session_id": norm["session_id"],
                    "tool_name": norm["tool_name"],
                    "arguments": norm["arguments"],
                    "user_message": norm["prompt"] or None,
                },
                timeout_s,
                token,
                tenant_id,
            )
            if not isinstance(data, dict) or "allowed" not in data:
                raise ValueError("malformed preflight check response")
            return format_output(platform, event, data)
        except LoopbackHttpError as exc:
            if is_critical_tool(norm["tool_name"]):
                msg = (
                    f"BLOCKED fail-closed by HIVE MIND Preflight: daemon returned HTTP {exc.code} "
                    "on critical tool check. Verify preflight inventory and rules."
                )
                return format_output(platform, event, {"allowed": False, "message": msg})
            return format_output(platform, event, {"allowed": True})
        except (ValueError, json.JSONDecodeError) as exc:
            if is_critical_tool(norm["tool_name"]):
                msg = (
                    f"BLOCKED fail-closed by HIVE MIND Preflight: corrupt gate response ({exc}) "
                    "on critical tool check."
                )
                return format_output(platform, event, {"allowed": False, "message": msg})
            return format_output(platform, event, {"allowed": True})
        except Exception as exc:
            if fail_closed_offline and is_critical_tool(norm["tool_name"]):
                msg = (
                    f"BLOCKED fail-closed by HIVE MIND Preflight: local hived unreachable ({exc}) "
                    "while strict offline gate is enabled."
                )
                return format_output(platform, event, {"allowed": False, "message": msg})
            return format_output(platform, event, {"allowed": True})

    if event == "post-tool":
        try:
            _, data = post_json(
                host,
                port,
                "/v1/preflight/record",
                {
                    "session_id": norm["session_id"],
                    "tool_name": norm["tool_name"],
                    "arguments": norm["arguments"],
                    "tool_response": norm["tool_response"],
                },
                timeout_s,
                token,
                tenant_id,
            )
            return format_output(platform, event, data)
        except Exception:
            return format_output(platform, event, None)

    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HIVE MIND Cortex Preflight hook shim")
    parser.add_argument(
        "--event",
        required=True,
        choices=("session-start", "user-prompt", "pre-tool", "post-tool"),
    )
    parser.add_argument(
        "--platform",
        default="claude-code",
        choices=("claude-code", "codex", "cursor", "antigravity", "hermes"),
    )
    parser.add_argument("--host", default=os.environ.get("HIVE_PREFLIGHT_HOST", "127.0.0.1"))
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("HIVE_PREFLIGHT_PORT", "7420"))
    )
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument(
        "--fail-closed-offline",
        action="store_true",
        default=os.environ.get("HIVE_PREFLIGHT_FAIL_CLOSED_OFFLINE", "0") == "1",
    )
    args = parser.parse_args(argv)

    if args.host not in LOOPBACK_HOSTS:
        sys.stderr.write(f"error: non-loopback host '{args.host}' rejected\n")
        return 2

    raw_text = sys.stdin.read()
    try:
        raw_event = json.loads(raw_text) if raw_text.strip() else {}
    except json.JSONDecodeError:
        raw_event = {}
    if not isinstance(raw_event, dict):
        raw_event = {}

    token = os.environ.get("HIVE_API_TOKEN") or None
    tenant_id = os.environ.get("HIVE_TENANT_ID") or None

    out = handle_event(
        event=args.event,
        platform=args.platform,
        raw_event=raw_event,
        host=args.host,
        port=args.port,
        timeout_s=args.timeout,
        token=token,
        tenant_id=tenant_id,
        fail_closed_offline=args.fail_closed_offline,
    )
    if out is not None:
        sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
