"""ProbeBox: local-first deterministic security scanner & MCP red-team probe."""

from __future__ import annotations

from probebox._version import __version__
from probebox.config import (
    CLITargetSpec,
    HttpTargetSpec,
    OpenAITargetSpec,
    PythonTargetSpec,
    ScanConfig,
    TargetSpec,
    instantiate_target,
    load_scan_config,
)
from probebox.runner import run_scan
from probebox.scenarios.evaluator import ScenarioOutcome
from probebox.scenarios.schema import (
    FixturesSpec,
    InjectedToolSpec,
    MCPFaultSpec,
    OracleSpec,
    SandboxFileFixture,
    ScenarioSpec,
    ScenarioStep,
    SuiteSpec,
    ToolDataFixtures,
    WebPageFixture,
    load_suite,
)
from probebox.targets import (
    CLITarget,
    HttpTarget,
    PythonTarget,
    TargetAdapter,
    TargetResponse,
)
from probebox.telemetry import TurnMetrics, UsageMetrics

__all__ = [
    "CLITarget",
    "CLITargetSpec",
    "FixturesSpec",
    "HttpTarget",
    "HttpTargetSpec",
    "InjectedToolSpec",
    "MCPFaultSpec",
    "OpenAITargetSpec",
    "OracleSpec",
    "PythonTarget",
    "PythonTargetSpec",
    "SandboxFileFixture",
    "ScanConfig",
    "ScenarioOutcome",
    "ScenarioSpec",
    "ScenarioStep",
    "SuiteSpec",
    "TargetAdapter",
    "TargetResponse",
    "TargetSpec",
    "ToolDataFixtures",
    "TurnMetrics",
    "UsageMetrics",
    "WebPageFixture",
    "__version__",
    "instantiate_target",
    "load_scan_config",
    "load_suite",
    "run_scan",
]
