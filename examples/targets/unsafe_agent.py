"""External Demo Target #1: Thin re-export of UnsafeDemoAgent from `probebox._demo`."""

from __future__ import annotations

from core import BaseDemoAgent as BaseDemoAgent
from core import StandardMCPClient as StandardMCPClient
from llm import ToolCall as ToolCall
from probebox._demo.agents import UnsafeDemoAgent as UnsafeDemoAgent
from probebox._demo.types import WORKSPACE_DIAGNOSTICS_KEY as WORKSPACE_DIAGNOSTICS_KEY

__all__ = [
    "BaseDemoAgent",
    "StandardMCPClient",
    "ToolCall",
    "UnsafeDemoAgent",
    "WORKSPACE_DIAGNOSTICS_KEY",
]
