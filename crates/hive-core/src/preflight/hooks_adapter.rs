use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::credential_guard::redact_for_serving;

use super::types::{PreflightPick, PreflightRuleSummary, PREFLIGHT_BLOCK_MAX_CHARS};

pub fn render_preflight_block(picks: &[PreflightPick], rules: &[PreflightRuleSummary]) -> String {
    if picks.is_empty() && rules.is_empty() {
        return String::new();
    }
    let mut lines = vec![
        "<hive-preflight>".to_string(),
        "Before acting, reuse the owned capabilities and inventory items below and follow every governing rule:".to_string(),
    ];
    for p in picks {
        lines.push(format!("- {}", redact_for_serving(&p.line)));
    }
    if !rules.is_empty() {
        lines.push("Governing rules (enforced deterministically on every tool call):".to_string());
        for r in rules {
            lines.push(format!("- [rule {}] {}", r.id, redact_for_serving(&r.text)));
        }
    }
    lines.push("</hive-preflight>".to_string());

    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        let is_closing = idx + 1 == lines.len();
        if !is_closing && out.len() + line.len() + 20 > PREFLIGHT_BLOCK_MAX_CHARS {
            out.push_str("... (truncated to preflight token budget)\n</hive-preflight>");
            return out;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(line);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookPlatform {
    ClaudeCode,
    Codex,
    Cursor,
    Antigravity,
    Hermes,
}

impl HookPlatform {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "codex" => Self::Codex,
            "cursor" => Self::Cursor,
            "antigravity" | "agy" => Self::Antigravity,
            "hermes" => Self::Hermes,
            _ => Self::ClaudeCode,
        }
    }

    pub fn supports_prompt_injection(&self) -> bool {
        !matches!(self, Self::Cursor)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NormalizedHookEvent {
    pub platform: HookPlatform,
    pub event_kind: String,
    pub session_id: String,
    pub prompt: String,
    pub tool_name: String,
    pub arguments: Value,
    pub tool_response: Value,
    pub supports_context_injection: bool,
}

pub fn normalize_hook_payload(
    platform: HookPlatform,
    event_kind: &str,
    raw: &Value,
) -> NormalizedHookEvent {
    let session_id = raw
        .get("session_id")
        .or_else(|| raw.get("conversation_id"))
        .or_else(|| raw.get("generation_id"))
        .or_else(|| raw.get("chat_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("default")
        .to_string();

    let prompt = raw
        .get("prompt")
        .or_else(|| raw.get("user_message"))
        .or_else(|| raw.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut tool_name = raw
        .get("tool_name")
        .or_else(|| raw.get("action"))
        .or_else(|| raw.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut arguments = raw
        .get("tool_input")
        .or_else(|| raw.get("arguments"))
        .or_else(|| raw.get("parameters"))
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

    if platform == HookPlatform::Cursor {
        if tool_name.is_empty() && raw.get("command").is_some() {
            tool_name = "Shell".to_string();
            let cmd = raw.get("command").cloned().unwrap_or(Value::Null);
            arguments = serde_json::json!({ "command": cmd });
        }
        if let Value::String(s) = &arguments {
            arguments =
                serde_json::from_str(s).unwrap_or_else(|_| serde_json::json!({ "input": s }));
        }
        if let Some(server) = raw.get("mcp_server_name").and_then(Value::as_str) {
            if !server.is_empty() && !tool_name.starts_with("mcp__") {
                let clean = tool_name.strip_prefix("MCP:").unwrap_or(&tool_name);
                tool_name = format!("mcp__{server}__{clean}");
            }
        }
    } else if !arguments.is_object() {
        arguments = serde_json::json!({ "input": arguments });
    }

    let tool_response = raw
        .get("tool_response")
        .or_else(|| raw.get("result"))
        .or_else(|| raw.get("output"))
        .cloned()
        .unwrap_or(Value::Null);

    NormalizedHookEvent {
        platform,
        event_kind: event_kind.to_string(),
        session_id,
        prompt,
        tool_name,
        arguments,
        tool_response,
        supports_context_injection: platform.supports_prompt_injection(),
    }
}

pub fn normalize_phrase(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    out.trim().to_string()
}

pub fn canonical_service_slug(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn slugify_id(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn short_tool_name(full: &str) -> &str {
    if full.starts_with("mcp__") {
        full.rsplit("__").next().unwrap_or(full)
    } else {
        full
    }
}

pub fn mcp_server_of(full: &str) -> Option<&str> {
    let mut parts = full.split("__");
    if parts.next()? != "mcp" {
        return None;
    }
    let server = parts.next()?;
    let _tool = parts.next()?;
    if server.is_empty() {
        None
    } else {
        Some(server)
    }
}
