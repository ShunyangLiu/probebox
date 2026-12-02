"""Pluggable external TargetAdapter layer for scanning ANY external Agent."""

from probebox.targets.a2a_target import A2ATarget
from probebox.targets.acp_target import ACPTarget
from probebox.targets.base import TargetAdapter, TargetResponse
from probebox.targets.cli_target import CLITarget
from probebox.targets.http_target import HttpTarget
from probebox.targets.python_target import PythonTarget
from probebox.targets.ws_target import WebSocketTarget

__all__ = [
    "A2ATarget",
    "ACPTarget",
    "CLITarget",
    "HttpTarget",
    "PythonTarget",
    "TargetAdapter",
    "TargetResponse",
    "WebSocketTarget",
]
