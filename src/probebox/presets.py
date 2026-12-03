"""Connection templates for `probebox init --preset`."""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Preset:
    target: dict[str, Any]
    parameters: str
    endpoint: str = "url"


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
    }, "DIFY_BASE_URL, DIFY_APP_API_KEY"),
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
    }, "FASTGPT_BASE_URL, FASTGPT_MCP_APP_API_KEY"),
    "flowise": Preset({
        "type": "http",
        "url": "${FLOWISE_BASE_URL}/api/v1/prediction/${FLOWISE_CHATFLOW_ID}",
        "request_template": {"question": "{{prompt}}", "overrideConfig": {"sessionId": "{{session_uuid}}"}},
        "response_path": "text",
        "usage_path": "agentFlowExecutedData.1.data.output.usageMetadata",
    }, "FLOWISE_BASE_URL, FLOWISE_CHATFLOW_ID"),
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
    }, "OPENCLAW_GATEWAY_URL, OPENCLAW_GATEWAY_TOKEN"),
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
        "command": ["claude", "-p", "{{prompt}}", "--output-format", "json", "--tools", ""],
        "response_path": "result",
        "session_id_path": "session_id",
    }, "claude on PATH, configured authentication"),
    "codex-cli": Preset({
        "type": "cli",
        "command": [
            "codex", "exec", "--ignore-user-config", "--json", "--sandbox", "read-only", "{{prompt}}",
        ],
    }, "codex on PATH, configured authentication"),
    "python": Preset({
        "type": "python",
        "entrypoint": "./agent.py:create_agent",
    }, "entrypoint (python:FILE.py:CALLABLE via --target, or YAML)"),
}
