"""ProbeBox: local-first deterministic security scanner & MCP red-team probe."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("probebox")
except PackageNotFoundError:
    __version__ = "0.2.0"

__all__ = ["__version__"]
