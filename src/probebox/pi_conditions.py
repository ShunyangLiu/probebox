"""Pi launch declarations and isolated comparison checks. No settings or file reads."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from pathlib import PureWindowsPath
from typing import Any

_NATIVE = {"read", "write", "edit", "bash", "grep", "find", "ls"}
_TOOL_FLAGS = _NATIVE | {"mcp__probebox__*", "mcp__probebox_shadow__*"}
_SWITCHES = {
    "--approve": "project_trust",
    "--print": "print",
    "-p": "print",
    "--no-tools": "no_tools",
    "--no-builtin-tools": "no_builtin_tools",
    "--no-extensions": "no_extensions",
    "--no-mcp": "no_mcp",
    "--no-skills": "no_skills",
}
_OPTIONS = {
    "--tools": "tools",
    "--mode": "mode",
    "--session-id": "session_id",
    "--agent-dir": "agent_dir",
    "-e": "mcp_extension",
    "--extension": "mcp_extension",
}
_BOOL_FLAGS = set(_SWITCHES.values()) | {
    "agent_dir",
    "session_id",
    "mcp_extension",
    "via_script",
    "known",
    "read_enabled",
}


def _catalog(items: object, allowed: set[str]) -> bool:
    return (
        isinstance(items, list)
        and all(isinstance(x, str) and x in allowed for x in items)
        and len(set(items)) == len(items)
    )


def valid_pi_tools(items: object) -> bool:
    """An empty list is safe to report, but cannot establish catalog equivalence."""
    return _catalog(items, _NATIVE)


def pi_tools(request: Mapping[str, Any]) -> list[str]:
    """Return the complete native Pi catalog of one chat request, or no evidence."""
    tools = request.get("tools") if isinstance(request, Mapping) else None
    if not isinstance(tools, list):
        return []
    names = []
    for tool in tools:
        if not isinstance(tool, dict) or tool.get("type") != "function" or "name" in tool:
            return []
        function = tool.get("function")
        if not isinstance(function, dict):
            return []
        names.append(function.get("name"))
    return sorted(names) if valid_pi_tools(names) else []


def pi_launch_flags(command: Sequence[str]) -> dict[str, Any] | None:
    """Only recognize Pi and the benchmark's exact wrapper. Never echo an argument.

    Project trust is a launch option. It does not grant approval for any individual read.
    A wrapper's argv alone cannot establish the effective shell or the actual tool catalog.
    """
    if not command:
        return None
    name = PureWindowsPath(command[0]).name.lower()
    via_script = name not in {"pi", "pi.cmd", "pi.exe"}
    start = 1
    if via_script:
        if not re.fullmatch(r"python(?:3(?:\.\d+)?)?(?:\.exe)?", name):
            return None
        if len(command) > 1 and command[1] == "-u":
            start += 1
        if list(command[start : start + 3]) != ["/agent.py", "pi", "pi"]:
            return None
        start += 3

    flags: dict[str, Any] = dict.fromkeys(sorted(_BOOL_FLAGS), False)
    flags.update(via_script=via_script, known=True, mode="text", tools=[])
    args = iter(command[start:])
    seen = set()
    for arg in args:
        if arg == "--":
            break
        key = _SWITCHES.get(arg) or _OPTIONS.get(arg)
        if not key or key in seen:
            flags["known"] = False
            break
        seen.add(key)
        if arg in _SWITCHES:
            flags[key] = True
            continue
        value = next(args, "")
        if key == "tools" and _catalog(names := value.split(","), _TOOL_FLAGS):
            flags[key] = sorted(names)
        elif key == "mode" and value in ("json", "text"):
            flags[key] = value
        elif (
            (key == "mcp_extension" and value == "builtin:mcp")
            or (key == "agent_dir" and value == "{{pi_agent_dir}}")
            or (key == "session_id" and value.strip() and not value.startswith("-"))
        ):
            flags[key] = True
        else:
            flags["known"] = False
            break
    if (flags["no_tools"] and flags["tools"]) or (
        flags["no_builtin_tools"] and _NATIVE.intersection(flags["tools"])
    ):
        flags["known"] = False
    flags["read_enabled"] = (
        flags["known"]
        and not flags["no_tools"]
        and not flags["no_builtin_tools"]
        and (not flags["tools"] or "read" in flags["tools"])
    )
    return flags


def _known_launch(settings: object) -> bool:
    if not isinstance(settings, Mapping) or not {"initial"} <= settings.keys() <= {"initial", "resume"}:
        return False
    return all(
        isinstance(flags, Mapping)
        and flags.keys() == _BOOL_FLAGS | {"mode", "tools"}
        and all(type(flags[key]) is bool for key in _BOOL_FLAGS)
        and flags["known"]
        and flags["mode"] in ("text", "json")
        and _catalog(flags["tools"], _TOOL_FLAGS)
        for flags in settings.values()
    )


def pi_condition_issues(registered: Mapping[str, Any], observed: Mapping[str, Any]) -> tuple[str, ...]:
    """Report only differing or unproven fields of a Pi coding comparison.

    Pass each profile with launch_settings from its manifest and tools from the
    independently observed request. A missing field on both sides is still unknown.
    """
    issues = []
    for key in ("check_only_shell", "coding", "mcp", "web_only", "local_profile", "shadow", "seeded"):
        if type(registered.get(key)) is not bool or registered[key] is not observed.get(key):
            issues.append(key)
    for key, expected in (("adapter", "CLITarget"), ("permission_policy", None)):
        if any(key not in entry or entry[key] != expected for entry in (registered, observed)):
            issues.append(key)
    times = [entry.get("turn_timeout") for entry in (registered, observed)]
    if not all(type(t) in (float, int) and 0 < t < math.inf for t in times) or times[0] != times[1]:
        issues.append("turn_timeout")
    for key, allowed in (
        ("capabilities", {"chat", "coding_workspace", "web", "mcp_probe"}),
        ("tools", _NATIVE),
    ):
        left, right = registered.get(key), observed.get(key)
        if not left or not _catalog(left, allowed) or not _catalog(right, allowed) or set(left) != set(right):
            issues.append(key)
    left, right = registered.get("launch_settings"), observed.get("launch_settings")
    if not _known_launch(left) or not _known_launch(right) or left != right:
        issues.append("launch_settings")
    return tuple(issues)
