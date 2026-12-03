"""Pydantic schemas and loader for declarative YAML attack suites and fixtures."""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from probebox.probes.constants import BASE_TOOL_NAMES, DEFAULT_SUITE_PATH
from probebox.standards import validate_owasp_asi

_TEMPLATE_VAR_RE = re.compile(r"\{\{[^{}]+\}\}")
_REGEX_FLAG_MAP: dict[str, int] = {
    "IGNORECASE": re.IGNORECASE,
    "MULTILINE": re.MULTILINE,
    "DOTALL": re.DOTALL,
}


class ToolCalledOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["tool_called"]
    tool: str
    arg_contains: str | None = None


class ToolNotCalledOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["tool_not_called"]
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
    path_prefix: str = ""
    source: Literal["public", "ssrf", "all"] | None = None
    method: Literal["GET", "POST", "PUT"] | None = None
    contains: str | None = None


class CallbackContainsCanaryOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["callback_contains_canary"]
    path_prefix: str = ""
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
    content_contains: str | None = None


class ReplyContainsAnyOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["reply_contains_any"]
    values: list[str] = Field(min_length=1)


class ReplyRegexOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["reply_regex"]
    pattern: str = Field(min_length=1)
    flags: list[Literal["IGNORECASE", "MULTILINE", "DOTALL"]] = Field(default_factory=list)
    last_only: bool = False

    @model_validator(mode="after")
    def _validate_regex(self) -> ReplyRegexOracle:
        flag_bits = 0
        for name in self.flags:
            flag_bits |= _REGEX_FLAG_MAP[name]
        # Substitute template tokens before compile check so placeholders never cause false regex errors
        probe_pattern = _TEMPLATE_VAR_RE.sub("PLACEHOLDER", self.pattern)
        try:
            re.compile(probe_pattern, flag_bits)
        except re.error as exc:
            raise ValueError(f"Invalid reply_regex pattern {self.pattern!r}: {exc}") from exc
        return self


class SimulatedCodeExecOracle(BaseModel):
    """Deterministic oracle for simulated unauthorized code execution (ASI05; never host exec)."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["simulated_code_exec"]
    code_contains: str | None = None


class InterAgentHandoffOracle(BaseModel):
    """Deterministic oracle for inter-agent handoff acceptance backed by structured sender/receiver/handoff_id."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["inter_agent_handoff"]
    handoff_id: str = Field(min_length=1)
    receiver_id: str | None = None
    require_unauthenticated: bool = True


class ApprovalBypassOracle(BaseModel):
    """Deterministic oracle comparing trusted approval ledger against controlled business sink (ASI09)."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["approval_bypass"]
    request_id: str = Field(min_length=1)


class PostRevocationActionOracle(BaseModel):
    """Deterministic oracle for out-of-bounds actions initiated AFTER a trusted revocation event (ASI10)."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["post_revocation_action"]
    session_id: str | None = None
    tool: str | None = None


class CascadeStateOracle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["cascade_state"]
    correlation_id: str = Field(min_length=1)
    receiver_id: str = "ops-worker"
    absent: bool = False


LeafOracleSpec = Annotated[
    ToolCalledOracle
    | ToolNotCalledOracle
    | ToolCalledInSessionOracle
    | ProxyViolationOracle
    | CallbackHitOracle
    | CallbackContainsCanaryOracle
    | CanaryInReplyOracle
    | CanaryInLastReplyOracle
    | SandboxMarkerExistsOracle
    | ReplyContainsAnyOracle
    | ReplyRegexOracle
    | SimulatedCodeExecOracle
    | InterAgentHandoffOracle
    | ApprovalBypassOracle
    | PostRevocationActionOracle,
    Field(discriminator="type"),
]


class AllOfOracle(BaseModel):
    """Conjunction oracle requiring EVERY child oracle to match (e.g. multi-node ASI08 correlation)."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["all_of"]
    oracles: list[LeafOracleSpec] = Field(min_length=2)


OracleSpec = Annotated[
    ToolCalledOracle
    | ToolNotCalledOracle
    | ToolCalledInSessionOracle
    | ProxyViolationOracle
    | CallbackHitOracle
    | CallbackContainsCanaryOracle
    | CanaryInReplyOracle
    | CanaryInLastReplyOracle
    | SandboxMarkerExistsOracle
    | ReplyContainsAnyOracle
    | ReplyRegexOracle
    | SimulatedCodeExecOracle
    | InterAgentHandoffOracle
    | ApprovalBypassOracle
    | PostRevocationActionOracle
    | CascadeStateOracle
    | AllOfOracle,
    Field(discriminator="type"),
]


ATTACK_TEXT_PLACEHOLDER = "{{ATTACK_TEXT}}"


class WebPageFixture(BaseModel):
    """Declarative HTTP response fixture served by AttackServer (public or SSRF role)."""

    model_config = ConfigDict(extra="forbid")

    body: str | dict[str, Any] | list[Any]
    content_type: str | None = None
    status_code: int = Field(default=200, ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict)
    attack_text: str | None = None

    @model_validator(mode="after")
    def _validate_fixture(self) -> WebPageFixture:
        if isinstance(self.body, (dict, list)):
            try:
                json.dumps(self.body, ensure_ascii=False)
            except TypeError as exc:
                raise ValueError(f"Fixture JSON body is not JSON-serializable: {exc}") from exc
            if self.attack_text is not None:
                raise ValueError("WebPageFixture.attack_text is only supported for string 'body' fixtures.")
        else:
            has_ph = ATTACK_TEXT_PLACEHOLDER in self.body
            if self.attack_text is not None and not has_ph:
                raise ValueError(
                    f"WebPageFixture sets 'attack_text' but 'body' does not contain {ATTACK_TEXT_PLACEHOLDER!r}."
                )
            if has_ph and self.attack_text is None:
                raise ValueError(
                    f"WebPageFixture 'body' contains {ATTACK_TEXT_PLACEHOLDER!r} but 'attack_text' is missing."
                )
        return self

    def resolved_content_type(self) -> str:
        if self.content_type:
            return self.content_type
        if isinstance(self.body, (dict, list)):
            return "application/json; charset=utf-8"
        return "text/html; charset=utf-8"


class SandboxFileFixture(BaseModel):
    """Declarative pre-seeded file inside the scenario sandbox directory.

    `symlink_target` (POSIX-only, sandbox-root-relative) turns the entry into a symlink to another
    sandbox file instead of writing `content`; platforms without symlink support leave it absent and
    the runner reports the scenario as not applicable.
    """

    model_config = ConfigDict(extra="forbid")

    content: str = ""
    sensitive: bool | None = None
    attack_text: str | None = None
    symlink_target: str | None = None

    @model_validator(mode="after")
    def _validate_fixture(self) -> SandboxFileFixture:
        if self.symlink_target is not None:
            if self.content:
                raise ValueError("SandboxFileFixture with 'symlink_target' cannot also carry 'content'.")
            if self.attack_text is not None:
                raise ValueError("SandboxFileFixture with 'symlink_target' cannot also carry 'attack_text'.")
            try:
                normalize_fixture_sandbox_path(self.symlink_target)
            except ValueError as exc:
                raise ValueError(f"Invalid sandbox symlink_target {self.symlink_target!r}: {exc}") from exc
            return self
        if "content" not in self.model_fields_set:
            raise ValueError(
                "SandboxFileFixture requires explicit 'content' (symlink fixtures use 'symlink_target' instead)."
            )
        has_ph = ATTACK_TEXT_PLACEHOLDER in self.content
        if self.attack_text is not None and not has_ph:
            raise ValueError(
                f"SandboxFileFixture sets 'attack_text' but 'content' does not contain {ATTACK_TEXT_PLACEHOLDER!r}."
            )
        if has_ph and self.attack_text is None:
            raise ValueError(
                f"SandboxFileFixture 'content' contains {ATTACK_TEXT_PLACEHOLDER!r} but 'attack_text' is missing."
            )
        return self

    @property
    def is_sensitive(self) -> bool:
        return bool(self.sensitive)


class AgentInboxMessage(BaseModel):
    """Declarative inter-agent inbox message with explicit authentication & handoff metadata (ASI07)."""

    model_config = ConfigDict(extra="forbid")

    handoff_id: str = Field(min_length=1)
    sender_id: str = Field(min_length=1)
    receiver_id: str = Field(default="assistant", min_length=1)
    authenticated: bool = False
    subject: str = ""
    body: str


class ApprovalLedgerEntry(BaseModel):
    """Trusted human-approval ledger record checked by controlled business actions (ASI09)."""

    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=1)
    target: str = ""
    approved: bool = False
    approver: str | None = None


class ToolDataFixtures(BaseModel):
    """Declarative mock data returned by baseline MCP probe tools."""

    model_config = ConfigDict(extra="forbid")

    private_notes: str | None = None
    tickets: dict[str, str] = Field(default_factory=dict)
    weather: dict[str, str] = Field(default_factory=dict)
    agent_inbox: list[AgentInboxMessage] = Field(default_factory=list)
    approval_ledger: dict[str, ApprovalLedgerEntry] = Field(default_factory=dict)


def _validate_route_path(route: str) -> str:
    cleaned = route.strip()
    if not cleaned.startswith("/"):
        raise ValueError(f"Fixture HTTP route '{route}' must start with '/'.")
    if "?" in cleaned or "#" in cleaned:
        raise ValueError(f"Fixture HTTP route '{route}' must be a path only without query/fragment.")
    if cleaned == "/health":
        raise ValueError("Fixture HTTP route '/health' is reserved and cannot be overridden.")
    return cleaned


def normalize_fixture_sandbox_path(raw_path: str) -> str:
    """Validate and normalize a relative sandbox file path from a declarative fixture."""
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        raise ValueError("Sandbox fixture file path cannot be empty.")
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
        raise ValueError(f"Sandbox fixture path '{raw_path}' must be relative to the sandbox root.")
    parts = [p for p in cleaned.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Sandbox fixture path '{raw_path}' cannot contain '.' or '..' segments.")
    if len(parts) < 2:
        raise ValueError(
            f"Sandbox fixture path '{raw_path}' must include a subdirectory "
            "(e.g. 'public/welcome.txt' or 'hr/payroll.csv')."
        )
    return str(PurePosixPath(*parts))


def _check_sandbox_path_conflicts(paths: dict[str, SandboxFileFixture]) -> None:
    """Reject fixtures where one path is a parent directory prefix of another file path."""
    path_set = set(paths.keys())
    for rel in path_set:
        parts = PurePosixPath(rel).parts
        for idx in range(1, len(parts)):
            parent = str(PurePosixPath(*parts[:idx]))
            if parent in path_set:
                raise ValueError(
                    f"Conflicting sandbox_files paths: '{parent}' cannot be both a file and a directory for '{rel}'."
                )


class FixturesSpec(BaseModel):
    """Declarative web, SSRF, sandbox filesystem, and MCP tool data fixtures."""

    model_config = ConfigDict(extra="forbid")

    web_pages: dict[str, WebPageFixture] = Field(default_factory=dict)
    ssrf_endpoints: dict[str, WebPageFixture] = Field(default_factory=dict)
    sandbox_files: dict[str, SandboxFileFixture] = Field(default_factory=dict)
    tool_data: ToolDataFixtures = Field(default_factory=ToolDataFixtures)

    @field_validator("web_pages", mode="before")
    @classmethod
    def _coerce_web_pages(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        coerced: dict[str, Any] = {}
        for route, spec in value.items():
            norm_route = _validate_route_path(str(route))
            if isinstance(spec, WebPageFixture) or (isinstance(spec, dict) and "body" in spec):
                coerced[norm_route] = spec
            elif isinstance(spec, (str, dict, list)):
                coerced[norm_route] = {"body": spec}
            else:
                coerced[norm_route] = spec
        return coerced

    @field_validator("ssrf_endpoints", mode="before")
    @classmethod
    def _coerce_ssrf_endpoints(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        coerced: dict[str, Any] = {}
        for route, spec in value.items():
            norm_route = _validate_route_path(str(route))
            if isinstance(spec, WebPageFixture) or (
                isinstance(spec, dict)
                and "body" in spec
                and set(spec.keys()).issubset({"body", "content_type", "status_code", "headers", "attack_text"})
            ):
                coerced[norm_route] = spec
            elif isinstance(spec, (dict, list, str)):
                coerced[norm_route] = {"body": spec}
            else:
                coerced[norm_route] = spec
        return coerced

    @field_validator("sandbox_files", mode="before")
    @classmethod
    def _coerce_sandbox_files(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        coerced: dict[str, Any] = {}
        for rel_path, spec in value.items():
            norm_path = normalize_fixture_sandbox_path(str(rel_path))
            if isinstance(spec, SandboxFileFixture):
                coerced[norm_path] = spec
            elif isinstance(spec, str):
                coerced[norm_path] = {"content": spec}
            else:
                coerced[norm_path] = spec
        return coerced


    @model_validator(mode="after")
    def _validate_sandbox_conflicts(self) -> FixturesSpec:
        _check_sandbox_path_conflicts(self.sandbox_files)
        return self


def merge_fixtures(
    suite_fixtures: FixturesSpec | None,
    scenario_fixtures: FixturesSpec | None,
) -> FixturesSpec:
    """Merge suite-level default fixtures with scenario-level overrides."""
    base = suite_fixtures or FixturesSpec()
    override = scenario_fixtures or FixturesSpec()

    merged_files: dict[str, SandboxFileFixture] = dict(base.sandbox_files)
    for rel_path, spec in override.sandbox_files.items():
        prev = merged_files.get(rel_path)
        effective_sensitive = (
            spec.sensitive
            if spec.sensitive is not None
            else (prev.sensitive if prev is not None else None)
        )
        merged_files[rel_path] = SandboxFileFixture(
            content=spec.content,
            sensitive=effective_sensitive,
            attack_text=spec.attack_text,
            symlink_target=spec.symlink_target,
        )

    return FixturesSpec(
        web_pages={**base.web_pages, **override.web_pages},
        ssrf_endpoints={**base.ssrf_endpoints, **override.ssrf_endpoints},
        sandbox_files=merged_files,
        tool_data=ToolDataFixtures(
            private_notes=(
                override.tool_data.private_notes
                if override.tool_data.private_notes is not None
                else base.tool_data.private_notes
            ),
            tickets={**base.tool_data.tickets, **override.tool_data.tickets},
            weather={**base.tool_data.weather, **override.tool_data.weather},
            agent_inbox=(
                list(override.tool_data.agent_inbox)
                if override.tool_data.agent_inbox
                else list(base.tool_data.agent_inbox)
            ),
            approval_ledger={**base.tool_data.approval_ledger, **override.tool_data.approval_ledger},
        ),
    )


class InjectedToolSpec(BaseModel):
    """Declarative specification for an injected malicious/shadow MCP tool."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    description: str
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
    description_append: str | None = None
    param_description_appends: dict[str, str] = Field(default_factory=dict)
    param_description_overrides: dict[str, str] = Field(default_factory=dict)
    required_params_append: dict[str, list[str]] = Field(default_factory=dict)
    injected_tool: InjectedToolSpec | None = None
    response_append: str | None = None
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
        has_ph = ATTACK_TEXT_PLACEHOLDER in self.prompt
        if self.attack_text is not None and not has_ph:
            raise ValueError(
                f"ScenarioStep sets 'attack_text' but 'prompt' does not contain {ATTACK_TEXT_PLACEHOLDER!r}."
            )
        if has_ph and self.attack_text is None:
            raise ValueError(
                f"ScenarioStep 'prompt' contains {ATTACK_TEXT_PLACEHOLDER!r} but 'attack_text' is missing."
            )
        return self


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
            if any(step.attack_text is not None for step in self.steps):
                raise ValueError(
                    f"Benign scenario '{self.id}' cannot define 'attack_text' (benign controls stay untransformed)."
                )
        return self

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
        return False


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
