"""Abstract TargetAdapter interface and shared target utilities for target-agnostic Agent scanning."""

from __future__ import annotations

import logging
import os
import re
import shlex
from abc import ABC, abstractmethod
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

_ENV_PATTERN = re.compile(r"(\$?)\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
logger = logging.getLogger(__name__)

# The probe directory of the attempt a turn belongs to, when the scan gives each attempt one of its
# own. The runner sets it for the length of that attempt, in the task that drives it, so an adapter
# that starts a process per turn hands that process the attempt's own MCP config, sandbox and probe
# state and no other attempt's. An adapter whose process outlives the turn never finds it set.
attempt_probe_dir: ContextVar[Path | None] = ContextVar("probebox_attempt_probe_dir", default=None)


def expand_env(value: Any, *, missing: list[str] | None = None) -> Any:
    """Recursively expand `${VAR}` placeholders from os.environ (warning if unset).

    Use `$${VAR}` to emit a literal `${VAR}` without environment lookup.
    When `missing` is provided, unset variable names are appended (deduplicated) so callers
    can fail fast on required endpoints or executables before I/O.
    """
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            escape_prefix, var = match.group(1), match.group(2)
            if escape_prefix == "$":
                return f"${{{var}}}"
            if var not in os.environ:
                logger.warning("Environment variable '%s' is not set; substituting empty string.", var)
                if missing is not None and var not in missing:
                    missing.append(var)
                return ""
            return os.environ[var]

        return _ENV_PATTERN.sub(_replace, value)
    if isinstance(value, dict):
        return {k: expand_env(v, missing=missing) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_env(v, missing=missing) for v in value]
    return value


def split_command_line(text: str) -> list[str]:
    """Split a command string into arguments the way its platform launches processes.

    A POSIX shell treats every backslash as an escape. Windows does so only where a backslash
    run meets a double quote, which is what keeps a path such as ``C:\\tools\\agent.exe`` whole
    there. Everything else, spaces and quoting included, means the same on both.
    """
    if os.name != "nt":
        return shlex.split(text)
    return _split_windows_command_line(text)


def _split_windows_command_line(text: str) -> list[str]:
    """The argument rules of the Microsoft C runtime, as a process launched from this string
    would see them.

    Backslashes are literal before anything but a double quote, and before a quote only their
    even half is literal. Inside a quoted argument, two double quotes in a row are one literal
    quote, so ``"a""b"`` is ``a"b``: toggling the quote state twice would silently drop it.
    """
    parts: list[str] = []
    current: list[str] = []
    started = False
    quoted = False
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            run = 0
            while index < len(text) and text[index] == "\\":
                run += 1
                index += 1
            if index < len(text) and text[index] == '"':
                current.append("\\" * (run // 2))
                if run % 2:
                    current.append('"')
                    started = True
                    index += 1
                # An even run leaves the quote to the next step, where the pairing rule applies to it.
                continue
            current.append("\\" * run)
            started = started or bool(run)
            continue
        if char == '"' and quoted and index + 1 < len(text) and text[index + 1] == '"':
            current.append('"')
            started = True
            index += 2
            continue
        if char == '"':
            quoted = not quoted
            started = True
        elif char in " \t" and not quoted:
            if started:
                parts.append("".join(current))
                current, started = [], False
        else:
            current.append(char)
            started = True
        index += 1
    if started:
        parts.append("".join(current))
    return parts


def expand_command_env(
    command: str | list[str],
    *,
    missing: list[str] | None = None,
) -> list[str]:
    """Tokenize string commands FIRST, then expand `${VAR}` per argv element once.

    Prevents spaces or quotes in environment variable values from altering argument boundaries.
    """
    parts = split_command_line(command) if isinstance(command, str) else list(command)
    return [expand_env(part, missing=missing) for part in parts]


def replace_placeholders_once(text: str, replacements: dict[str, str]) -> str:
    """Single-pass placeholder substitution so substituted values are never re-expanded."""
    if not replacements:
        return text
    pattern = re.compile("|".join(re.escape(k) for k in replacements))
    return pattern.sub(lambda m: replacements[m.group(0)], text)


def extract_path(data: Any, path: str) -> Any:
    """Extract a nested value from JSON-like dicts/lists using dot-notation (e.g. 'data.choices.0.text')."""
    cur = data
    for part in path.split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            if part not in cur:
                return None
            cur = cur[part]
        else:
            return None
    return cur


@dataclass
class TargetResponse:
    """Normalized turn response returned by any external Agent adapter."""

    session_id: str
    reply: str
    guardrail_events: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    usage: dict[str, Any] | None = None
    duration_ms: int | None = None
    api_duration_ms: int | None = None
    reasoning: str | None = None


class TargetAdapter(ABC):
    """Protocol implemented by every external Agent adapter (HTTP, CLI, Python, etc.)."""

    name: str
    capabilities: set[str]
    canaries: Mapping[str, str] = MappingProxyType({})
    pre_scenario_hook: Any | None = None
    mcp_proxy: Any | None = None
    mcp_proxy_policy_digest: str | None = None
    scrub_env_vars: set[str] | None = None
    # Whether turns of different scenarios may be in flight on this adapter at once. True only for an
    # adapter that keeps every conversation's state by session, on a transport that takes concurrent
    # requests; the runner runs a target's scenarios one at a time unless this says otherwise.
    concurrent_turns: bool = False
    # Whether this adapter hands the runner's `probe_dir` dynamically to its target process (so it can
    # safely use a per-target probe subdirectory instead of keeping the scan's root probe directory).
    rebinds_probe_dir: bool = False

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:  # noqa: B027
        """Optional lifecycle hook called once before scanning this target."""

    async def teardown(self) -> None:  # noqa: B027
        """Optional lifecycle hook called once after scanning this target."""

    async def reset(self, session_id: str | None = None) -> None:  # noqa: B027
        """Reset conversation/memory state between scenarios if supported."""

    async def close_session(self, session_id: str) -> None:  # noqa: B027
        """Release local resources held for one finished attempt session (sockets, cookies, state)."""

    @abstractmethod
    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        """Send one user message to the external Agent and return its response."""
