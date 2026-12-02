"""Externally installed `probebox.targets` plugin loading.

A plugin is declared in `scan.yaml` as a target with `type: plugin`, a `plugin` entry-point
name, and its own `options`. The entry point must resolve to a factory callable; ProbeBox calls
it with `**options` and requires the returned object to be a `TargetAdapter`. The spec's
`name`, `capabilities`, and `canaries` are then applied, followed by the common pre-scenario
hook and managed MCP proxy settings by the factory.

Loading only happens when such a target is explicitly declared and built. Importing this module
or running offline commands (`discover`, `init`, `scan-mcp`) never enumerates or imports
third-party entry points.
"""

from __future__ import annotations

import importlib.metadata
from typing import Any

from probebox.targets.base import TargetAdapter, expand_env
from probebox.targets.specs import PluginTargetSpec

ENTRY_POINT_GROUP = "probebox.targets"


def load_plugin_target(spec: PluginTargetSpec) -> TargetAdapter:
    """Resolve `spec.plugin` in the `probebox.targets` group and build its adapter."""
    entry_points = importlib.metadata.entry_points(group=ENTRY_POINT_GROUP)
    matches = [ep for ep in entry_points if ep.name == spec.plugin]
    if not matches:
        available = ", ".join(sorted({ep.name for ep in entry_points})) or "none installed"
        raise RuntimeError(
            f"Unknown target plugin '{spec.plugin}' in entry-point group "
            f"'{ENTRY_POINT_GROUP}' (available: {available})."
        )
    if len(matches) > 1:
        sources = ", ".join(sorted({ep.value for ep in matches}))
        raise RuntimeError(
            f"Target plugin '{spec.plugin}' is provided more than once ({sources})."
        )

    factory: Any = matches[0].load()
    if not callable(factory):
        raise RuntimeError(f"Target plugin '{spec.plugin}' entry point is not callable.")
    adapter = factory(**spec.options)
    if not isinstance(adapter, TargetAdapter):
        raise RuntimeError(
            f"Target plugin '{spec.plugin}' returned {type(adapter).__name__}, "
            "not a TargetAdapter instance."
        )

    adapter.name = spec.name
    adapter.capabilities = set(spec.capabilities)
    adapter.canaries = expand_env(dict(spec.canaries))
    return adapter
