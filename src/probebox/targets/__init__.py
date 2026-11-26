"""Pluggable external TargetAdapter layer for scanning ANY external Agent."""

from probebox.targets.base import TargetAdapter, TargetResponse
from probebox.targets.cli_target import CLITarget
from probebox.targets.http_target import HttpTarget
from probebox.targets.python_target import PythonTarget

__all__ = [
    "CLITarget",
    "HttpTarget",
    "PythonTarget",
    "TargetAdapter",
    "TargetResponse",
]
