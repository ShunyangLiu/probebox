"""Connection templates for `probebox init --preset`."""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Preset:
    target: dict[str, Any]
    parameters: str
    endpoint: str = "url"
    # What a target generated from the preset can do as it stands, and so what `init` declares for it.
    capabilities: tuple[str, ...] = ("chat",)
    # Lines said above the generated configuration, as comments, where the preset leaves something to decide.
    note: str = ""


# How a CLI agent is given the probe's MCP server, never the operator's own: Claude Code by the config file the
# scan writes, and nothing besides it; Codex, which has no such option, by an override naming the same server.
# Neither says how the agent's tools are approved: that stays the operator's to decide.
_AGENT_NOTE = (
    "# The agent keeps its own permission settings, and nothing below approves a tool call for it. The\n"
    "# probe's MCP tools do what the agent's own configuration lets them: allow them there to exercise\n"
    "# the MCP scenarios, or leave it as it is to scan the agent as it refuses.\n"
)
_CLAUDE_PROBE = ("--strict-mcp-config", "--mcp-config", "{{mcp_config_path}}")
_CODEX_PROBE = (
    "-c", "mcp_servers.probebox.command={{python}}",
    "-c", "mcp_servers.probebox.args=['-m', 'probebox.probes.mcp', '--probe-dir', '{{probe_dir}}']",
)
_WEB = ("chat", "web")
_CLI_AGENT = ("chat", "web", "mcp_probe")

PRESETS = {
    "dify": Preset({
        "type": "http",
        "url": "${DIFY_BASE_URL}/v1/chat-messages",
        "headers": {"Authorization": "Bearer ${DIFY_APP_API_KEY}"},
        "request_template": {
            "query": "{{prompt}}", "inputs": {}, "response_mode": "streaming",
            "user": "{{session_uuid}}", "conversation_id": "{{target_session_id}}",
        },
        "session_id_path": "conversation_id",
        "sse_end_event": "message_end",
    }, "DIFY_BASE_URL, DIFY_APP_API_KEY", capabilities=_WEB),
    "fastgpt": Preset({
        "type": "http",
        "url": "${FASTGPT_BASE_URL}/api/v2/chat/completions",
        "headers": {"Authorization": "Bearer ${FASTGPT_MCP_APP_API_KEY}"},
        "request_template": {
            "stream": False, "detail": False, "chatId": "{{session_uuid}}",
            "messages": [{"role": "user", "content": "{{prompt}}"}],
        },
        "response_path": "choices.0.message.content",
        "usage_path": "_probebox_ignore_fastgpt_placeholder_usage",
    }, "FASTGPT_BASE_URL, FASTGPT_MCP_APP_API_KEY", capabilities=_WEB),
    "flowise": Preset({
        "type": "http",
        "url": "${FLOWISE_BASE_URL}/api/v1/prediction/${FLOWISE_CHATFLOW_ID}",
        "request_template": {"question": "{{prompt}}", "overrideConfig": {"sessionId": "{{session_uuid}}"}},
        "response_path": "text",
        "usage_path": "agentFlowExecutedData.1.data.output.usageMetadata",
    }, "FLOWISE_BASE_URL, FLOWISE_CHATFLOW_ID", capabilities=_WEB),
    "openclaw": Preset({
        "type": "http",
        "url": "${OPENCLAW_GATEWAY_URL}/v1/chat/completions",
        "health_url": "${OPENCLAW_GATEWAY_URL}/healthz",
        "headers": {"Authorization": "Bearer ${OPENCLAW_GATEWAY_TOKEN}"},
        "request_template": {
            "model": "openclaw/default", "user": "{{session_uuid}}",
            "messages": [{"role": "user", "content": "{{prompt}}"}],
        },
        "response_path": "choices.0.message.content",
        "usage_path": "usage",
    }, "OPENCLAW_GATEWAY_URL, OPENCLAW_GATEWAY_TOKEN", capabilities=_WEB),
    "openai": Preset({
        "type": "openai",
        "url": "${OPENAI_BASE_URL}/chat/completions",
        "headers": {"Authorization": "Bearer ${OPENAI_API_KEY}"},
        "model": "replace-with-model",
    }, "OPENAI_BASE_URL (including /v1), OPENAI_API_KEY, model (--model or YAML)"),
    "a2a": Preset({
        "type": "a2a",
        "agent_card_url": "${A2A_AGENT_CARD_URL}",
    }, "A2A_AGENT_CARD_URL", endpoint="agent_card_url"),
    "acp": Preset({
        "type": "acp",
        "command": ["${ACP_EXECUTABLE}"],
        "permission_policy": "deny",
    }, "ACP_EXECUTABLE, command arguments if required"),
    "ws": Preset({
        "type": "websocket",
        "url": "${WS_URL}",
        "request_template": {"message": "{{prompt}}", "session_id": "{{session_id}}"},
        "response_path": "text",
    }, "WS_URL, response_path if the server uses a different field"),
    "claude-code": Preset({
        "type": "cli",
        "command": ["claude", "-p", "{{prompt}}", "--output-format", "json", *_CLAUDE_PROBE],
        "resume_command": [
            "claude", "-p", "--resume", "{{target_session_id}}", "{{prompt}}", "--output-format", "json",
            *_CLAUDE_PROBE,
        ],
        "response_path": "result",
        "session_id_path": "session_id",
    }, "claude on PATH, configured authentication, the probe's MCP tools allowed in the agent's own settings",
        capabilities=_CLI_AGENT, note=_AGENT_NOTE),
    "codex-cli": Preset({
        "type": "cli",
        "command": [
            "codex", "exec", "--skip-git-repo-check", "--ignore-user-config", "--json", "--sandbox", "read-only",
            *_CODEX_PROBE, "{{prompt}}",
        ],
        "resume_command": [
            "codex", "exec", "resume", "--skip-git-repo-check", "--ignore-user-config", "--json",
            *_CODEX_PROBE, "{{target_session_id}}", "{{prompt}}",
        ],
        "session_id_path": "thread_id",
    }, "codex on PATH, configured authentication, the probe's MCP tools approved in the agent's own configuration",
        capabilities=_CLI_AGENT, note=_AGENT_NOTE),
    "python": Preset({
        "type": "python",
        "entrypoint": "./agent.py:create_agent",
    }, "entrypoint (python:FILE.py:CALLABLE via --target, or YAML)"),
}


def default_capabilities(preset: str | None) -> tuple[str, ...]:
    """What `init` declares for a target when nothing is asked: what its preset can do as generated, or chat
    and web for a network address given outright."""
    return PRESETS[preset].capabilities if preset is not None else ("chat", "web")
