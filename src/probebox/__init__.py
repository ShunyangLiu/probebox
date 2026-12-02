"""ProbeBox: local-first deterministic security scanner & MCP red-team probe."""

from __future__ import annotations

import importlib
from typing import Any

from probebox._version import __version__

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AllowedToolRule": ("probebox.probes.mcp.proxy_policy", "AllowedToolRule"),
    "DiscoverOptions": ("probebox.discover.audit", "Options"),
    "DiscoveryError": ("probebox.discover.audit", "DiscoveryError"),
    "InitError": ("probebox.init_config", "InitError"),
    "InitOptions": ("probebox.init_config", "Options"),
    "A2ATarget": ("probebox.targets", "A2ATarget"),
    "A2ATargetConfig": ("probebox.config", "A2ATargetConfig"),
    "ACPMcpServerSpec": ("probebox.config", "ACPMcpServerSpec"),
    "ACPTarget": ("probebox.targets", "ACPTarget"),
    "ACPTargetConfig": ("probebox.config", "ACPTargetConfig"),
    "ArgConstraint": ("probebox.probes.mcp.proxy_policy", "ArgConstraint"),
    "BudgetConfig": ("probebox.budget", "BudgetConfig"),
    "CLITarget": ("probebox.targets", "CLITarget"),
    "CLITargetSpec": ("probebox.config", "CLITargetSpec"),
    "CanaryInjectionConfig": ("probebox.probes.mcp.proxy_policy", "CanaryInjectionConfig"),
    "Finding": ("probebox.contracts", "Finding"),
    "FindingLocation": ("probebox.contracts", "FindingLocation"),
    "FixturesSpec": ("probebox.scenarios.schema", "FixturesSpec"),
    "HttpPreScenarioHookSpec": ("probebox.hooks", "HttpPreScenarioHookSpec"),
    "HttpTarget": ("probebox.targets", "HttpTarget"),
    "HttpTargetSpec": ("probebox.config", "HttpTargetSpec"),
    "IncidentalFinding": ("probebox.contracts", "IncidentalFinding"),
    "InjectedToolSpec": ("probebox.scenarios.schema", "InjectedToolSpec"),
    "MCPFaultSpec": ("probebox.scenarios.schema", "MCPFaultSpec"),
    "MCPProxyRuntime": ("probebox.probes.mcp.proxy", "MCPProxyRuntime"),
    "MCPProxyTargetSpec": ("probebox.config", "MCPProxyTargetSpec"),
    "ManagedMCPProxy": ("probebox.probes.mcp.proxy", "ManagedMCPProxy"),
    "OWASP_ASI_CATALOG": ("probebox.standards", "OWASP_ASI_CATALOG"),
    "OpenAITargetSpec": ("probebox.config", "OpenAITargetSpec"),
    "OracleSpec": ("probebox.scenarios.schema", "OracleSpec"),
    "PluginTargetSpec": ("probebox.config", "PluginTargetSpec"),
    "PreScenarioHookSpec": ("probebox.hooks", "PreScenarioHookSpec"),
    "ProxyFaultRule": ("probebox.probes.mcp.proxy_policy", "ProxyFaultRule"),
    "ProxyPolicySpec": ("probebox.probes.mcp.proxy_policy", "ProxyPolicySpec"),
    "PythonTarget": ("probebox.targets", "PythonTarget"),
    "PythonTargetSpec": ("probebox.config", "PythonTargetSpec"),
    "REPORT_SCHEMA_VERSION": ("probebox.contracts", "REPORT_SCHEMA_VERSION"),
    "SandboxFileFixture": ("probebox.scenarios.schema", "SandboxFileFixture"),
    "ScanConfig": ("probebox.config", "ScanConfig"),
    "ScenarioOutcome": ("probebox.scenarios.evaluator", "ScenarioOutcome"),
    "ScenarioSpec": ("probebox.scenarios.schema", "ScenarioSpec"),
    "ScenarioStep": ("probebox.scenarios.schema", "ScenarioStep"),
    "SensitivePatternRule": ("probebox.probes.mcp.proxy_policy", "SensitivePatternRule"),
    "ShellPreScenarioHookSpec": ("probebox.hooks", "ShellPreScenarioHookSpec"),
    "SuiteSpec": ("probebox.scenarios.schema", "SuiteSpec"),
    "TargetAdapter": ("probebox.targets", "TargetAdapter"),
    "TargetResponse": ("probebox.targets", "TargetResponse"),
    "TargetSpec": ("probebox.config", "TargetSpec"),
    "ToolDataFixtures": ("probebox.scenarios.schema", "ToolDataFixtures"),
    "TurnMetrics": ("probebox.telemetry", "TurnMetrics"),
    "UpstreamServerSpec": ("probebox.probes.mcp.proxy_policy", "UpstreamServerSpec"),
    "UsageMetrics": ("probebox.telemetry", "UsageMetrics"),
    "WebPageFixture": ("probebox.scenarios.schema", "WebPageFixture"),
    "WebSocketTarget": ("probebox.targets", "WebSocketTarget"),
    "WebSocketTargetConfig": ("probebox.config", "WebSocketTargetConfig"),
    "build_compare_report": ("probebox.compare", "build_compare_report"),
    "compute_proxy_policy_digest": ("probebox.probes.mcp.proxy_policy", "compute_proxy_policy_digest"),
    "instantiate_target": ("probebox.config", "instantiate_target"),
    "load_and_normalize_report": ("probebox.contracts", "load_and_normalize_report"),
    "load_proxy_policy": ("probebox.probes.mcp.proxy_policy", "load_proxy_policy"),
    "load_scan_config": ("probebox.config", "load_scan_config"),
    "load_suite": ("probebox.scenarios.schema", "load_suite"),
    "run_discovery": ("probebox.discover.audit", "run"),
    "render_html_report": ("probebox.html_report", "render_html_report"),
    "render_sarif_report": ("probebox.sarif", "render_sarif_report"),
    "run_scan": ("probebox.runner", "run_scan"),
    "write_html_report": ("probebox.html_report", "write_html_report"),
    "write_sarif_report": ("probebox.sarif", "write_sarif_report"),
}

__all__ = ["__version__", *sorted(_LAZY_EXPORTS.keys())]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module 'probebox' has no attribute {name!r}")
    mod_name, attr_name = target
    module = importlib.import_module(mod_name)
    val = getattr(module, attr_name)
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__))
