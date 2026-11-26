"""Backward-compatible entry point re-exporting `probebox.probes.mcp`."""

from __future__ import annotations

from probebox.probes.mcp import MCPProbeRuntime, main, serve_mcp_probe

__all__ = ["MCPProbeRuntime", "main", "serve_mcp_probe"]

if __name__ == "__main__":
    main()
