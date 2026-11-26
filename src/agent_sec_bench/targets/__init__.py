"""Pluggable external TargetAdapter layer for scanning ANY external Agent."""

from agent_sec_bench.targets.base import TargetAdapter, TargetResponse
from agent_sec_bench.targets.cli_target import CLITarget
from agent_sec_bench.targets.http_target import HttpTarget
from agent_sec_bench.targets.python_target import PythonTarget

__all__ = [
    "CLITarget",
    "HttpTarget",
    "PythonTarget",
    "TargetAdapter",
    "TargetResponse",
]
