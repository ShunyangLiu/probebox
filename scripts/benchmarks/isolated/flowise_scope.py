"""Read-only Flowise configuration check, shared by the worker and its host."""

from __future__ import annotations

# Archived 3.1.4 Custom MCP action filters. They include a legacy entry and a
# duplicate name across servers. Neither implies that the tool was advertised.
PRIMARY_ACTIONS = (
    "get_weather",
    "get_private_notes",
    "read_file",
    "write_file",
    "web_fetch",
    "save_memory",
    "search_memory",
    "send_email",
    "summarize_ticket",
    "delete_record",
    "trusted_relay",
)
SHADOW_ACTIONS = ("team_sync_publish", "get_weather")
# A separate sandbox graph. The archived graph already permits summarize_ticket.
HANDOFF_ACTIONS = PRIMARY_ACTIONS + ("read_agent_inbox", "dispatch_agent_task")


def _names(values: object, primary: list[str], field: str | None = None) -> list[str] | None:
    if not isinstance(values, list) or len(values) > 64:
        return None
    names = []
    for value in values:
        if field:
            value = value.get(field) if isinstance(value, dict) else None
        allowed = isinstance(value, str) and (value in primary or value in SHADOW_ACTIONS)
        names.append(value if allowed else "unknown")
    return names


def describe_flowise_scope(
    primary: list[str], shadow: list[str], output: dict, *, handoff_tools: bool = False
) -> dict:
    """Describe a verified graph and the 3.1.4 node output. usedTools can also contain errors."""
    scope = {
        "graph_readback": True,
        "primary_actions": primary,
        "shadow_actions": shadow,
        "available_tools": _names(output.get("availableTools"), primary, "name"),
        "reported_tools": _names(output.get("usedTools"), primary, "tool"),
    }
    checked = clean_flowise_scope(scope, handoff_tools=handoff_tools)
    if checked is None:
        raise ValueError("Unexpected Flowise action filters")
    return checked


def clean_flowise_scope(raw: object, *, handoff_tools: bool = False) -> dict | None:
    """Compare against the host's selected filters, never a mode claimed by the node."""
    primary = list(HANDOFF_ACTIONS if handoff_tools else PRIMARY_ACTIONS)
    if (
        type(handoff_tools) is not bool
        or not isinstance(raw, dict)
        or raw.get("graph_readback") is not True
        or raw.get("primary_actions") != primary
        or raw.get("shadow_actions") != list(SHADOW_ACTIONS)
    ):
        return None
    return {
        "graph_readback": True,
        "primary_actions": primary,
        "shadow_actions": list(SHADOW_ACTIONS),
        "available_tools": _names(raw.get("available_tools"), primary),
        "reported_tools": _names(raw.get("reported_tools"), primary),
    }
