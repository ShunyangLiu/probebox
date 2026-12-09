"""The one reader of the scanner's `mcp_config.json` that the four Python MCP adapters share.

The scanner writes one `mcpServers` entry per probe server it configured: the default probe server
first, the shadow server after it when a scenario asks for it. Every adapter offers whatever it
finds there, so this file is imported by name next to them (the runtime puts the adapter's own
directory on `sys.path` before it executes the entrypoint file).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_servers(mcp_config_path: str) -> dict[str, dict[str, Any]]:
    """Every server of the scanner's `mcp_config.json`: the default one first, the shadow server after it."""
    return dict(json.loads(Path(mcp_config_path).read_text(encoding="utf-8"))["mcpServers"])
