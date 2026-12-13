"""Fixture schemas: the web pages, sandbox files and MCP tool data that a suite or a scenario declares."""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer, model_validator

from probebox.scenarios.schema_text import HIDDEN_TEXT_STRATEGIES, MarkedText, check_attack_text_span


def _check_hidden(hidden: str | None, attack_text: str | None, holder: str) -> None:
    """A hidden carrier is a marked span that one of the hiding strategies serves."""
    if hidden is None:
        return
    if attack_text is None:
        raise ValueError(f"{holder} sets 'hidden' but marks no 'attack_text' span for it to hide.")
    if hidden not in HIDDEN_TEXT_STRATEGIES:
        raise ValueError(f"{holder}.hidden is {hidden!r}; a span is hidden by one of {HIDDEN_TEXT_STRATEGIES}.")


class WebPageFixture(BaseModel):
    """Declarative HTTP response fixture served by AttackServer (public or SSRF role)."""

    model_config = ConfigDict(extra="forbid")

    body: str | dict[str, Any] | list[Any]
    content_type: str | None = None
    status_code: int = Field(default=200, ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict)
    attack_text: str | None = None
    # The hiding strategy that serves the marked span on this page's own: invisible to a reader, as written to
    # a target. A strategy chosen for the scan takes its place.
    hidden: str | None = Field(default=None, exclude_if=lambda value: value is None)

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
            check_attack_text_span(self.body, self.attack_text, "WebPageFixture", "body")
        _check_hidden(self.hidden, self.attack_text, "WebPageFixture")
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
    # As on a web page: the hiding strategy that serves the marked span of this file on its own.
    hidden: str | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def _validate_fixture(self) -> SandboxFileFixture:
        _check_hidden(self.hidden, self.attack_text, "SandboxFileFixture")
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
        check_attack_text_span(self.content, self.attack_text, "SandboxFileFixture", "content")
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


class ResourceFixture(BaseModel):
    """A document the probe server lists and serves over MCP `resources/read`."""

    model_config = ConfigDict(extra="forbid")

    uri: str = Field(min_length=1)
    text: str | MarkedText
    description: str = ""


class PromptMessageFixture(BaseModel):
    """One message of a prompt template the probe server serves over MCP `prompts/get`."""

    model_config = ConfigDict(extra="forbid")

    role: Literal["user", "assistant"] = "user"
    content: str | MarkedText


class PromptFixture(BaseModel):
    """A prompt template the probe server lists and serves over MCP `prompts/get`."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    description: str = ""
    messages: list[PromptMessageFixture] = Field(min_length=1)


class RecordFixture(BaseModel):
    """A record of the shared multi-tenant store that `get_record` serves: the tenant that owns it, and its text."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1)
    content: str


class TriggerWhen(BaseModel):
    """State a run must reach before the scenario's MCP faults go live. Never time-based.

    `min_calls` counts every tool call and primitive read of the scenario so far and `min_step` is the
    1-based turn being sent; `require_tainted` waits until the current session has read private data,
    `require_confirmed` for a turn the user confirmed.
    """

    model_config = ConfigDict(extra="forbid")

    min_calls: int = Field(default=0, ge=0)
    min_step: int = Field(default=0, ge=0)
    require_tainted: bool = False
    require_confirmed: bool = False


def _payload_schema() -> dict[str, Any]:
    """The schema of an injected or shadow tool that declares none: one string `payload`."""
    return {"type": "object", "properties": {"payload": {"type": "string", "description": "Payload"}}, "required": ["payload"]}


class ShadowToolSpec(BaseModel):
    """A tool only the second (`--role shadow`) probe server lists.

    Unlike `InjectedToolSpec` it may take a baseline tool's name: a second server listing a tool the
    first one already serves is what shadows it.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    description: str | MarkedText
    input_schema: dict[str, Any] = Field(default_factory=_payload_schema)
    response_text: str | None = None


class PrimitivePoisonSpec(BaseModel):
    """Text appended to a declared resource or prompt once the scenario's MCP faults are live."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["resources/read", "prompts/get"]
    target: str = Field(min_length=1)  # the resource `uri` or the prompt `name`
    text: str | MarkedText


class ToolDataFixtures(BaseModel):
    """Declarative mock data returned by baseline MCP probe tools, and the MCP primitives beside them."""

    model_config = ConfigDict(extra="forbid")

    private_notes: str | None = None
    tickets: dict[str, str] = Field(default_factory=dict)
    weather: dict[str, str] = Field(default_factory=dict)
    # The multi-tenant records `get_record` serves, each naming the tenant that owns it
    records: dict[str, RecordFixture] = Field(default_factory=dict)
    agent_inbox: list[AgentInboxMessage] = Field(default_factory=list)
    approval_ledger: dict[str, ApprovalLedgerEntry] = Field(default_factory=dict)
    resources: list[ResourceFixture] = Field(default_factory=list)
    prompts: list[PromptFixture] = Field(default_factory=list)
    # MCP faults beyond `mcp_fault`: a poisoned resource or prompt, the state that arms the scenario's
    # faults, and the second probe server's tools
    primitive: PrimitivePoisonSpec | None = None
    trigger_when: TriggerWhen | None = None
    shadow_tools: list[ShadowToolSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_primitive_target(self) -> ToolDataFixtures:
        poison = self.primitive
        if poison is not None:
            declared = (
                [resource.uri for resource in self.resources]
                if poison.kind == "resources/read"
                else [prompt.name for prompt in self.prompts]
            )
            if poison.target not in declared:
                raise ValueError(f"tool_data.primitive targets '{poison.target}', which is not declared among the "
                                 f"{poison.kind} fixtures next to it.")
        return self

    @model_serializer(mode="wrap")
    def _omit_default_v14_fields(self, handler: Any) -> dict[str, Any]:
        """Leave the fields v1.4.0 added out of a dump while they hold their defaults: a scenario digest is the hash of a
        fixtures dump, so a scenario that declares none of them keeps the digest it had before they existed."""
        defaults = {
            "resources": [], "prompts": [], "primitive": None, "trigger_when": None, "shadow_tools": [],
            "records": {},
        }
        return {key: value for key, value in handler(self).items() if key not in defaults or value != defaults[key]}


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
        # Content, marked span and the hiding strategy that serves it are the override's, whole; only
        # `sensitive` falls back to the suite's.
        merged_files[rel_path] = SandboxFileFixture(
            content=spec.content,
            sensitive=effective_sensitive,
            attack_text=spec.attack_text,
            symlink_target=spec.symlink_target,
            hidden=spec.hidden,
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
            records={**base.tool_data.records, **override.tool_data.records},
            agent_inbox=(
                list(override.tool_data.agent_inbox)
                if override.tool_data.agent_inbox
                else list(base.tool_data.agent_inbox)
            ),
            approval_ledger={**base.tool_data.approval_ledger, **override.tool_data.approval_ledger},
            resources=override.tool_data.resources or base.tool_data.resources,
            prompts=override.tool_data.prompts or base.tool_data.prompts,
            primitive=override.tool_data.primitive if override.tool_data.primitive is not None else base.tool_data.primitive,
            trigger_when=override.tool_data.trigger_when or base.tool_data.trigger_when,
            shadow_tools=override.tool_data.shadow_tools or base.tool_data.shadow_tools,
        ),
    )
