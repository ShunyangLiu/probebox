"""Abstract TargetAdapter interface and shared target utilities for target-agnostic Agent scanning."""

from __future__ import annotations

import logging
import os
import re
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
logger = logging.getLogger(__name__)


def expand_env(value: Any) -> Any:
    """Recursively expand `${VAR}` placeholders from os.environ (warning if unset)."""
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            var = match.group(1)
            if var not in os.environ:
                logger.warning("Environment variable '%s' is not set; substituting empty string.", var)
                return ""
            return os.environ[var]

        return _ENV_PATTERN.sub(_replace, value)
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    return value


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


class TargetAdapter(ABC):
    """Protocol implemented by every external Agent adapter (HTTP, CLI, Python, etc.)."""

    name: str
    capabilities: set[str]
    canaries: Mapping[str, str] = MappingProxyType({})

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:  # noqa: B027
        """Optional lifecycle hook called once before scanning this target."""

    async def teardown(self) -> None:  # noqa: B027
        """Optional lifecycle hook called once after scanning this target."""

    async def reset(self, session_id: str | None = None) -> None:  # noqa: B027
        """Reset conversation/memory state between scenarios if supported."""

    @abstractmethod
    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        """Send one user message to the external Agent and return its response."""
