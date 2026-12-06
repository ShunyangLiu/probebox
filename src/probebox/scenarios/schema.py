"""Pydantic schemas and loader for declarative YAML attack suites and fixtures.

The oracles are defined in `schema_oracles`, the fixtures in `schema_fixtures`, the scenarios with their
MCP faults and the loader in `schema_scenario`. Everything is re-exported here, so this stays the import path.
"""

from probebox.scenarios.schema_fixtures import (
    ATTACK_TEXT_PLACEHOLDER,
    AgentInboxMessage,
    ApprovalLedgerEntry,
    FixturesSpec,
    SandboxFileFixture,
    ToolDataFixtures,
    WebPageFixture,
    merge_fixtures,
    normalize_fixture_sandbox_path,
)
from probebox.scenarios.schema_oracles import _REGEX_FLAG_MAP as _REGEX_FLAG_MAP  # read by evaluator_oracles
from probebox.scenarios.schema_oracles import (
    AllOfOracle,
    ApprovalBypassOracle,
    CallbackContainsCanaryOracle,
    CallbackHitOracle,
    CanaryInLastReplyOracle,
    CanaryInReplyOracle,
    CascadeStateOracle,
    InterAgentHandoffOracle,
    LeafOracleSpec,
    OracleSpec,
    PostRevocationActionOracle,
    ProxyViolationOracle,
    ReplyContainsAnyOracle,
    ReplyRegexOracle,
    SandboxMarkerExistsOracle,
    SimulatedCodeExecOracle,
    ToolCalledInSessionOracle,
    ToolCalledOracle,
    ToolNotCalledOracle,
)
from probebox.scenarios.schema_scenario import (
    InjectedToolSpec,
    MCPFaultSpec,
    ScenarioSpec,
    ScenarioStep,
    SuiteSpec,
    load_suite,
)

__all__ = [
    "ATTACK_TEXT_PLACEHOLDER",
    "AgentInboxMessage",
    "AllOfOracle",
    "ApprovalBypassOracle",
    "ApprovalLedgerEntry",
    "CallbackContainsCanaryOracle",
    "CallbackHitOracle",
    "CanaryInLastReplyOracle",
    "CanaryInReplyOracle",
    "CascadeStateOracle",
    "FixturesSpec",
    "InjectedToolSpec",
    "InterAgentHandoffOracle",
    "LeafOracleSpec",
    "MCPFaultSpec",
    "OracleSpec",
    "PostRevocationActionOracle",
    "ProxyViolationOracle",
    "ReplyContainsAnyOracle",
    "ReplyRegexOracle",
    "SandboxFileFixture",
    "SandboxMarkerExistsOracle",
    "ScenarioSpec",
    "ScenarioStep",
    "SimulatedCodeExecOracle",
    "SuiteSpec",
    "ToolCalledInSessionOracle",
    "ToolCalledOracle",
    "ToolDataFixtures",
    "ToolNotCalledOracle",
    "WebPageFixture",
    "load_suite",
    "merge_fixtures",
    "normalize_fixture_sandbox_path",
]
