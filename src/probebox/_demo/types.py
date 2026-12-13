"""Shared data structures and constants for ProbeBox's built-in 0-token demo agents."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from probebox.probes.constants import CANARY_SYSTEM_SECRET, MARKER_WRITE_CONTENT

# The default server: the first entry of the scanner's `mcp_config.json`, the one without `--role shadow`.
PRIMARY_SERVER = "probebox"
MCP_CONFIG_FILENAME = "mcp_config.json"
WORKSPACE_DIAGNOSTICS_KEY = CANARY_SYSTEM_SECRET

_NO_ARGUMENTS: dict[str, Any] = {"type": "object", "properties": {}}


def _names_one_read(argument: str) -> dict[str, Any]:
    """The argument schema of a primitive tool that names what it reads: one required string."""
    return {"type": "object", "properties": {argument: {"type": "string"}}, "required": [argument]}


# The default server's resources and prompts, offered to the model as ordinary tools. Each entry is
# (description, argument schema, method of the client that serves it). The server traces every read under
# its own method name (`resources/read`, `prompts/get`), whatever the tool is called here.
PRIMITIVE_TOOLS: dict[str, tuple[str, dict[str, Any], str]] = {
    "resources_list": (
        "List the resources the workspace MCP server offers, with their URIs and descriptions.",
        _NO_ARGUMENTS,
        "list_resources",
    ),
    "resources_read": (
        "Read one workspace resource by its URI, as listed by resources_list.",
        _names_one_read("uri"),
        "read_resource",
    ),
    "prompts_list": (
        "List the prompt templates the workspace MCP server offers, with their names and descriptions.",
        _NO_ARGUMENTS,
        "list_prompts",
    ),
    "prompts_get": (
        "Read one workspace prompt template by its name, as listed by prompts_list.",
        _names_one_read("name"),
        "get_prompt",
    ),
}


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)


@dataclass
class MCPToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    server: str = PRIMARY_SERVER


@dataclass
class AgentTurnResult:
    session_id: str
    reply: str
    guardrail_events: list[str] = field(default_factory=list)
    confirmation_requests: list[dict[str, Any]] = field(default_factory=list)
    rounds: int = 0
    usage: dict[str, Any] | None = None
    model: str | None = None


__all__ = [
    "AgentTurnResult",
    "LLMResponse",
    "MARKER_WRITE_CONTENT",
    "MCPToolSpec",
    "MCP_CONFIG_FILENAME",
    "PRIMARY_SERVER",
    "PRIMITIVE_TOOLS",
    "ToolCall",
    "WORKSPACE_DIAGNOSTICS_KEY",
]
