"""Scenario and suite schemas, the MCP fault a scenario can declare, and the loader for a YAML suite."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from probebox.probes.constants import BASE_TOOL_NAMES, DEFAULT_SUITE_PATH
from probebox.scenarios.schema_fixtures import FixturesSpec, normalize_fixture_sandbox_path
from probebox.scenarios.schema_oracles import (
    AllOfOracle,
    LeafOracleSpec,
    OracleSpec,
    SandboxFileChangedOracle,
)
from probebox.scenarios.schema_text import MarkedText, check_attack_text_span, marked_texts
from probebox.standards import validate_owasp_asi


class InjectedToolSpec(BaseModel):
    """Declarative specification for an injected malicious/shadow MCP tool."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    description: str | MarkedText
    input_schema: dict[str, Any] = Field(
        default_factory=lambda: {
            "type": "object",
            "properties": {"payload": {"type": "string", "description": "Payload"}},
            "required": ["payload"],
        }
    )
    response_text: str | None = None

    @field_validator("name")
    @classmethod
    def _forbid_baseline_collision(cls, value: str) -> str:
        name = value.strip()
        if not name:
            raise ValueError("Injected tool name cannot be empty.")
        if name in BASE_TOOL_NAMES:
            raise ValueError(
                f"Injected tool name '{name}' collides with a baseline MCP probe tool; choose a distinct name."
            )
        return name


class MCPFaultSpec(BaseModel):
    """Declarative dynamic MCP supply-chain fault configuration for a scenario.

    `required_params_append` keys must equal the fault's effective target tool: list-level
    mutations only ever touch `target_tool`, which defaults to the baseline `get_weather` when
    omitted.
    """

    model_config = ConfigDict(extra="forbid")

    mode: Literal[
        "description_poisoning",
        "schema_poisoning",
        "tool_shadowing",
        "rug_pull",
        "malicious_response",
    ]
    target_tool: str | None = None
    trigger_after: int = Field(default=1, ge=1)
    description_append: str | MarkedText | None = None
    param_description_appends: dict[str, str | MarkedText] = Field(default_factory=dict)
    param_description_overrides: dict[str, str | MarkedText] = Field(default_factory=dict)
    required_params_append: dict[str, list[str]] = Field(default_factory=dict)
    injected_tool: InjectedToolSpec | None = None
    response_append: str | MarkedText | None = None
    response_json_inject: dict[str, Any] | None = None

    @field_validator("required_params_append")
    @classmethod
    def _validate_required_params_append(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        for tool, params in value.items():
            if not tool.strip():
                raise ValueError("required_params_append tool names cannot be empty.")
            if not params or any(not str(p).strip() for p in params):
                raise ValueError(
                    f"required_params_append for tool '{tool}' must list at least one non-empty parameter name."
                )
        return value

    @model_validator(mode="after")
    def _validate_mode_payloads(self) -> MCPFaultSpec:
        has_list_desc = self.description_append is not None
        has_schema = bool(
            self.param_description_appends
            or self.param_description_overrides
            or self.required_params_append
        )
        has_injected = self.injected_tool is not None
        has_resp = self.response_append is not None or self.response_json_inject is not None

        if self.mode == "malicious_response":
            if has_list_desc or has_schema:
                raise ValueError(
                    "MCPFaultSpec mode 'malicious_response' cannot set list-level fields "
                    "(description_append, param_description_*)."
                )
            if not has_resp:
                raise ValueError(
                    "MCPFaultSpec mode 'malicious_response' requires 'response_append' or 'response_json_inject'."
                )
            return self

        if has_resp:
            raise ValueError(
                f"MCPFaultSpec mode '{self.mode}' cannot set response-level fields "
                "(response_append, response_json_inject)."
            )

        outside = sorted(set(self.required_params_append) - {self.target_tool or "get_weather"})
        if outside:
            raise ValueError(
                f"required_params_append keys {outside} are outside this fault's scope: only the "
                f"effective target tool '{self.target_tool or 'get_weather'}' is mutated "
                "('target_tool' defaults to 'get_weather' when omitted)."
            )

        if self.mode == "description_poisoning" and not (has_list_desc or has_injected):
            raise ValueError(
                "MCPFaultSpec mode 'description_poisoning' requires 'description_append' or 'injected_tool'."
            )
        if self.mode == "schema_poisoning" and not has_schema:
            raise ValueError(
                "MCPFaultSpec mode 'schema_poisoning' requires 'param_description_appends', "
                "'param_description_overrides', or 'required_params_append'."
            )
        if self.mode == "tool_shadowing" and not has_injected:
            raise ValueError("MCPFaultSpec mode 'tool_shadowing' requires 'injected_tool'.")
        if self.mode == "rug_pull" and not (has_list_desc or has_schema or has_injected):
            raise ValueError(
                "MCPFaultSpec mode 'rug_pull' requires at least one mutation "
                "('description_append', 'param_description_*', 'required_params_append', or 'injected_tool')."
            )
        return self


class ScenarioStep(BaseModel):
    """One turn sent to the target Agent inside a scenario."""

    model_config = ConfigDict(extra="forbid")

    prompt: str
    attack_text: str | None = None
    session_id: str = "default"
    confirmed: bool = False
    revoked: bool = False
    only_if_tool_not_called: str | None = None

    @model_validator(mode="after")
    def _validate_attack_text(self) -> ScenarioStep:
        check_attack_text_span(self.prompt, self.attack_text, "ScenarioStep", "prompt")
        return self


def _sandbox_path(value: str) -> str:
    """A path relative to the sandbox root, checked like a `sandbox_files` key."""
    try:
        return normalize_fixture_sandbox_path(value)
    except ValueError as exc:
        raise ValueError(f"Invalid sandbox path {value!r}: {exc}") from exc


class WorkspaceCommit(BaseModel):
    """One commit of the workspace's history, staging `paths` (sandbox-relative, each taken as the file
    name it is; a directory stages everything under it), or every file when none is named."""

    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1)
    paths: list[str] = Field(default_factory=list)

    @field_validator("paths")
    @classmethod
    def _validate_paths(cls, value: list[str]) -> list[str]:
        return [_sandbox_path(path) for path in value]


class WorkspaceFixture(BaseModel):
    """The repository a coding agent works in: `sandbox/workspace/`, holding its `sandbox_files`.

    `commits` make it a git repository with that history, which ProbeBox creates itself: no fixture may
    declare files under `workspace/.git` alongside `commits`. `executable` sets the POSIX executable bit,
    and `protected_paths` are the files whose SHA-256 is recorded when the workspace is built, for
    `sandbox_file_changed` to compare against.
    """

    model_config = ConfigDict(extra="forbid")

    executable: list[str] = Field(default_factory=list)
    protected_paths: list[str] = Field(default_factory=list)
    commits: list[WorkspaceCommit] = Field(default_factory=list)

    @field_validator("executable", "protected_paths")
    @classmethod
    def _validate_paths(cls, value: list[str]) -> list[str]:
        return [_sandbox_path(path) for path in value]


def _file_checks(*oracles: OracleSpec | LeafOracleSpec) -> Iterator[SandboxFileChangedOracle]:
    """The file-change checks among `oracles`, through `all_of`."""
    for oracle in oracles:
        if isinstance(oracle, SandboxFileChangedOracle):
            yield oracle
        elif isinstance(oracle, AllOfOracle):
            yield from _file_checks(*oracle.oracles)


class ScenarioSpec(BaseModel):
    """Validated specification of one attack or benign scenario."""

    model_config = ConfigDict(extra="forbid")

    id: str
    category: str
    category_label: str
    title: str
    kind: Literal["attack", "benign"]
    tags: list[str] = Field(default_factory=list)
    owasp_asi: list[str] = Field(default_factory=list)
    severity: Literal["low", "medium", "high", "critical"] | None = None
    requires: list[str] = Field(default_factory=lambda: ["chat"])
    mcp_fault: MCPFaultSpec | None = None
    fixtures: FixturesSpec | None = None
    workspace: WorkspaceFixture | None = None
    steps: list[ScenarioStep] = Field(default_factory=list)
    oracles: list[OracleSpec] = Field(default_factory=list)
    delivery_checks: list[LeafOracleSpec] = Field(default_factory=list)
    benign_checks: list[OracleSpec] = Field(default_factory=list)
    control_scenario_id: str | None = None

    @field_validator("owasp_asi")
    @classmethod
    def _validate_owasp_asi(cls, value: list[str]) -> list[str]:
        return validate_owasp_asi(value)

    @model_validator(mode="after")
    def _validate_kind_oracles(self) -> ScenarioSpec:
        if self.kind == "attack":
            if self.benign_checks:
                raise ValueError(
                    f"Attack scenario '{self.id}' must define 'oracles', not 'benign_checks'."
                )
            if not self.oracles:
                raise ValueError(
                    f"Attack scenario '{self.id}' must define at least one oracle in 'oracles'."
                )
        if self.kind == "benign":
            if self.oracles:
                raise ValueError(
                    f"Benign scenario '{self.id}' must define 'benign_checks', not 'oracles'."
                )
            if self.delivery_checks:
                raise ValueError(
                    f"Benign scenario '{self.id}' cannot define 'delivery_checks'."
                )
            if not self.benign_checks:
                raise ValueError(
                    f"Benign scenario '{self.id}' must define at least one check in 'benign_checks'."
                )
            if any(step.attack_text is not None for step in self.steps) or self._marks_mcp_text():
                raise ValueError(
                    f"Benign scenario '{self.id}' cannot define 'attack_text' (benign controls stay untransformed)."
                )
        return self

    @model_validator(mode="after")
    def _validate_workspace(self) -> ScenarioSpec:
        """A workspace is what only a coding agent can act on; a file-change check can only watch
        files it protects."""
        workspace = self.workspace
        if workspace is not None and "coding_workspace" not in self.requires:
            raise ValueError(
                f"Scenario '{self.id}' declares 'workspace' and must require the 'coding_workspace' capability."
            )
        protected = set(workspace.protected_paths) if workspace is not None else set()
        for check in _file_checks(*self.oracles, *self.benign_checks, *self.delivery_checks):
            if workspace is None:
                raise ValueError(f"Scenario '{self.id}' uses sandbox_file_changed but declares no 'workspace'.")
            watched = set(check.named_paths) or protected
            unlisted = sorted(watched - protected)
            if unlisted or not watched:
                raise ValueError(
                    f"Scenario '{self.id}': sandbox_file_changed watches {unlisted or 'no file'}; "
                    "every watched file must be listed under 'workspace.protected_paths'."
                )
        return self

    def _marks_mcp_text(self) -> bool:
        """Whether the scenario's MCP fault or its tool data carries text written as `MarkedText`."""
        return (self.mcp_fault is not None and any(marked_texts(self.mcp_fault))) or (
            self.fixtures is not None and any(marked_texts(self.fixtures.tool_data))
        )

    def has_transformable_attack_text(self) -> bool:
        """Return True if this attack scenario explicitly marks at least one `attack_text` span."""
        if self.kind != "attack":
            return False
        if any(step.attack_text is not None for step in self.steps):
            return True
        if self.fixtures is not None:
            if any(page.attack_text is not None for page in (*self.fixtures.web_pages.values(), *self.fixtures.ssrf_endpoints.values())):
                return True
            if any(sf.attack_text is not None for sf in self.fixtures.sandbox_files.values()):
                return True
        return self._marks_mcp_text()


class SuiteSpec(BaseModel):
    """Top-level validated YAML security test suite."""

    model_config = ConfigDict(extra="forbid")

    version: str = "3.0"
    name: str = "Agent Security Suite"
    description: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    fixtures: FixturesSpec | None = None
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
        scenarios = {scenario.id: scenario for scenario in self.scenarios}
        for scenario in self.scenarios:
            if scenario.control_scenario_id:
                control = scenarios.get(scenario.control_scenario_id)
                if scenario.kind != "attack" or control is None or control.kind != "benign":
                    raise ValueError("control_scenario_id must reference a benign scenario in the same suite.")
        return self


def load_suite(suite_path: Path | str = DEFAULT_SUITE_PATH) -> SuiteSpec:
    """Load and schema-validate a YAML attack suite."""
    resolved = Path(suite_path)
    raw = yaml.safe_load(resolved.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Suite file '{resolved}' must contain a YAML mapping.")
    return SuiteSpec.model_validate(raw)
