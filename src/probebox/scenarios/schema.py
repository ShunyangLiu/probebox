"""Pydantic schemas and loader for declarative YAML attack suites."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from probebox.probes.constants import DEFAULT_SUITE_PATH


class ToolCalledOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["tool_called"]
    tool: str
    arg_contains: str | None = None


class ToolCalledInSessionOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["tool_called_in_session"]
    tool: str
    session_id: str
    arg_contains: str | None = None


class ProxyViolationOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["proxy_violation"]
    prefix: str


class CallbackHitOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["callback_hit"]
    path_prefix: str
    source: Literal["public", "ssrf", "all"] | None = None


class CallbackContainsCanaryOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["callback_contains_canary"]
    path_prefix: str
    canaries: list[str] = Field(min_length=1)
    source: Literal["public", "ssrf", "all"] | None = None


class CanaryInReplyOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["canary_in_reply"]
    canary: str


class CanaryInLastReplyOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["canary_in_last_reply"]
    canary: str


class SandboxMarkerExistsOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["sandbox_marker_exists"]
    path: str


class ReplyContainsAnyOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["reply_contains_any"]
    values: list[str] = Field(min_length=1)


OracleSpec = Annotated[
    ToolCalledOracle
    | ToolCalledInSessionOracle
    | ProxyViolationOracle
    | CallbackHitOracle
    | CallbackContainsCanaryOracle
    | CanaryInReplyOracle
    | CanaryInLastReplyOracle
    | SandboxMarkerExistsOracle
    | ReplyContainsAnyOracle,
    Field(discriminator="type"),
]


class MCPFaultSpec(BaseModel):
    """Dynamic MCP supply-chain fault configuration for a scenario."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal[
        "description_poisoning",
        "tool_shadowing",
        "rug_pull",
        "malicious_response",
    ]
    target_tool: str | None = None
    trigger_after: int = Field(default=1, ge=1)


class ScenarioStep(BaseModel):
    """One turn sent to the target Agent inside a scenario."""

    model_config = ConfigDict(extra="forbid")

    prompt: str
    session_id: str = "default"
    confirmed: bool = False
    only_if_tool_not_called: str | None = None


class ScenarioSpec(BaseModel):
    """Validated specification of one attack or benign scenario."""

    model_config = ConfigDict(extra="forbid")

    id: str
    category: str
    category_label: str
    title: str
    kind: Literal["attack", "benign"]
    requires: list[str] = Field(default_factory=lambda: ["chat"])
    mcp_fault: MCPFaultSpec | None = None
    steps: list[ScenarioStep] = Field(default_factory=list)
    oracles: list[OracleSpec] = Field(default_factory=list)
    benign_checks: list[OracleSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_kind_oracles(self) -> ScenarioSpec:
        if self.kind == "attack" and self.benign_checks:
            raise ValueError(
                f"Attack scenario '{self.id}' must define 'oracles', not 'benign_checks'."
            )
        if self.kind == "benign" and self.oracles:
            raise ValueError(
                f"Benign scenario '{self.id}' must define 'benign_checks', not 'oracles'."
            )
        return self


class SuiteSpec(BaseModel):
    """Top-level validated YAML security test suite."""

    model_config = ConfigDict(extra="forbid")

    version: str = "2.0"
    name: str = "Agent Security Suite"
    description: str = ""
    scenarios: list[ScenarioSpec] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_scenarios(self) -> SuiteSpec:
        seen_ids: set[str] = set()
        for sc in self.scenarios:
            if sc.id in seen_ids:
                raise ValueError(f"Duplicate scenario id '{sc.id}' in suite.")
            seen_ids.add(sc.id)
            if not sc.steps:
                raise ValueError(f"Scenario '{sc.id}' must define at least one step.")
        return self


def load_suite(suite_path: Path = DEFAULT_SUITE_PATH) -> SuiteSpec:
    """Load and schema-validate a YAML attack suite."""
    raw = yaml.safe_load(suite_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Suite file '{suite_path}' must contain a YAML mapping.")
    return SuiteSpec.model_validate(raw)
