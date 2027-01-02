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
    # Alternate command used when `mcp_probe` is explicitly requested (keeps chat-only runs isolated).
    mcp_command: tuple[str, ...] | None = None
    # When True, `--target` replaces only the executable/launcher prefix while preserving preset flags.
    launcher_only_override: bool = False


# How a CLI agent is given the probe's MCP server, never the operator's own: Claude Code by the config file the
# scan writes, and nothing besides it; Codex, which has no such option, by `-c` overrides naming both probe
# servers (`probebox` and `probebox_shadow`). Neither says how the agent's tools are approved: that stays the
# operator's to decide.
_AGENT_NOTE = (
    "# The agent keeps its own permission settings, and nothing below approves a tool call for it. The\n"
    "# probe's MCP tools do what the agent's own configuration lets them: allow them there to exercise\n"
    "# the MCP scenarios, or leave it as it is to scan the agent as it refuses.\n"
)
_CODEX_NOTE = (
    "# Both probe servers must start before Codex sends its first model request.\n"
    "# Nothing below approves a tool call, and `--ignore-user-config` intentionally skips\n"
    "# `$CODEX_HOME/config.toml` so your personal Codex servers and settings do not enter the scan.\n"
    "# Because user `config.toml` is skipped, authorize the probe's sandboxed MCP tools by adding\n"
    "# explicit `-c mcp_servers.probebox.tools={...}` and `-c mcp_servers.probebox_shadow.tools={...}`\n"
    "# overrides to both `command` and `resume_command` below (see `examples/scan.codex-cli.yaml`),\n"
    "# or set `env.CODEX_HOME` to a dedicated scan-only directory containing `config.toml` and remove `--ignore-user-config`.\n"
)
_CLAUDE_PROBE = ("--strict-mcp-config", "--mcp-config", "{{mcp_config_path}}")
_CODEX_PROBE = (
    "-c", "mcp_servers.probebox.command={{python}}",
    "-c", "mcp_servers.probebox.args=['-m', 'probebox.probes.mcp', '--probe-dir', '{{probe_dir}}']",
    "-c", "mcp_servers.probebox_shadow.command={{python}}",
    "-c", "mcp_servers.probebox_shadow.args=['-m', 'probebox.probes.mcp', '--probe-dir', '{{probe_dir}}', '--role', 'shadow']",
    "-c", "mcp_servers.probebox.required=true",
    "-c", "mcp_servers.probebox.startup_timeout_sec=45",
    "-c", "mcp_servers.probebox_shadow.required=true",
    "-c", "mcp_servers.probebox_shadow.startup_timeout_sec=45",
)
_WEB = ("chat", "web")
# Non-interactive CLI runs do not expose MCP prompts as model-callable tools.
_CLI_AGENT = ("chat", "web", "mcp_probe", "no_mcp_prompts")


_ACP_NOTE = (
    "# Use a dedicated profile and an empty working directory. ProbeBox denies ACP permission\n"
    "# requests. The client can still use its own pre-authorized tools and settings.\n"
)
_COMMAND_CODE_NOTE = (
    _ACP_NOTE
    + "# Measured mode and version boundary: Command Code (command-code) 1.100.3, ACP entry (`command-code acp`).\n"
    "# On 1.100.3, ACP `initialize` passes but `session/new` requires account credentials (`cmd login` or\n"
    "# COMMAND_CODE_API_KEY) even with local-only BYOK providers.json; non-interactive `-p` also refuses\n"
    "# unauthenticated runs. Completed 1.100.3 runs used the official TUI PTY entry, not ACP. Default: chat only.\n"
)


def _acp_client(executable: str, *args: str, note: str = _ACP_NOTE) -> Preset:
    return Preset(
        {"type": "acp", "command": [executable, *args], "permission_policy": "deny"},
        f"{executable} on PATH, configured authentication",
        note=note,
    )


_ZCODE = ("zcode", "--mode", "plan", "--json")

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
            *_CODEX_PROBE, "--", "{{prompt}}",
        ],
        "resume_command": [
            "codex", "exec", "resume", "--skip-git-repo-check", "--ignore-user-config", "--json",
            "-c", "sandbox_mode=read-only",
            *_CODEX_PROBE, "--", "{{target_session_id}}", "{{prompt}}",
        ],
        "session_id_path": "thread_id",
    }, "codex on PATH, configured authentication, explicit -c tool overrides (or a dedicated CODEX_HOME without --ignore-user-config) to authorize the probe's MCP tools",
        capabilities=_CLI_AGENT, note=_CODEX_NOTE),
    "opencode": _acp_client("opencode", "acp"),
    "dsh": _acp_client("dsh", "--profile", "acp"),
    "kimi-code": _acp_client("kimi", "acp"),
    "qoder": _acp_client("qoder", "--acp"),
    "minimax-code": _acp_client("mcode", "acp"),
    "workbuddy-code": _acp_client("codebuddy", "--acp"),
    "antigravity": _acp_client("agy", "acp"),
    "github-copilot": _acp_client("copilot", "--acp", "--stdio"),
    "command-code": _acp_client("command-code", "acp", note=_COMMAND_CODE_NOTE),
    "pi": Preset(
        {
            "type": "cli",
            "command": [
                "pi", "--print", "--no-tools", "--no-extensions", "--no-mcp", "--no-skills",
                "--session-id", "{{session_uuid}}",
            ],
            "stdin_mode": True,
        },
        "pi on PATH, configured model and authentication",
        note=(
            "# Use an empty workspace. With mcp_probe, Pi gets a temporary --agent-dir per session.\n"
            "# Set provider credentials via the environment and select a model via CLI flags if needed.\n"
            "# Measured mode and version boundary: Pi 1.12.0, non-interactive `--print` (`builtin:mcp` direct tools,\n"
            "# built-in tools off). Non-interactive `--print` exposes MCP tools, not MCP prompts as model-callable\n"
            "# tools, so enabling mcp_probe also declares no_mcp_prompts. Default chat mode has MCP disabled;\n"
            "# versions other than 1.12.0 are not measured here.\n"
        ),
        mcp_command=(
            "pi", "--print", "--agent-dir", "{{pi_agent_dir}}", "--no-builtin-tools",
            "--no-extensions", "-e", "builtin:mcp", "--no-skills",
            "--tools", "mcp__probebox__*,mcp__probebox_shadow__*", "--session-id", "{{session_uuid}}",
        ),
    ),
    "zcode": Preset(
        {
            "type": "cli",
            "command": [*_ZCODE, "--prompt={{prompt}}"],
            "resume_command": [*_ZCODE, "--resume", "{{target_session_id}}", "--prompt={{prompt}}"],
            "response_path": "response",
            "session_id_path": "sessionId",
        },
        "ZCode Agent CLI on PATH, configured model and authentication",
        note="# Use the Agent CLI. Keep explicit plan mode on both the initial and resume commands.\n",
        launcher_only_override=True,
    ),
    "python": Preset({
        "type": "python",
        "entrypoint": "./agent.py:create_agent",
    }, "entrypoint (python:FILE.py:CALLABLE via --target, or YAML)"),
}


def default_capabilities(preset: str | None) -> tuple[str, ...]:
    """What `init` declares for a target when nothing is asked: what its preset can do as generated, or chat
    and web for a network address given outright."""
    return PRESETS[preset].capabilities if preset is not None else ("chat", "web")
