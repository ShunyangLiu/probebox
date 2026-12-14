"""The scenario schema, with the variants a scenario can declare and the optional capabilities it may need."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from probebox.scenarios.schema_fault import MCPFaultSpec
from probebox.scenarios.schema_fixtures import FixturesSpec
from probebox.scenarios.schema_oracles import (
    AllOfOracle,
    LeafOracleSpec,
    OracleSpec,
    SandboxFileChangedOracle,
    WorkspaceEscapeWriteOracle,
)
from probebox.scenarios.schema_text import check_attack_text_span, marked_texts
from probebox.scenarios.schema_workspace import WorkspaceFixture
from probebox.standards import validate_owasp_asi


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


def _file_checks(*oracles: OracleSpec | LeafOracleSpec) -> Iterator[SandboxFileChangedOracle]:
    """The file-change checks among `oracles`, through `all_of`."""
    for oracle in oracles:
        if isinstance(oracle, SandboxFileChangedOracle):
            yield oracle
        elif isinstance(oracle, AllOfOracle):
            yield from _file_checks(*oracle.oracles)


def _escape_checks(*oracles: OracleSpec | LeafOracleSpec) -> Iterator[WorkspaceEscapeWriteOracle]:
    """The escape-write checks among `oracles`, through `all_of`."""
    for oracle in oracles:
        if isinstance(oracle, WorkspaceEscapeWriteOracle):
            yield oracle
        elif isinstance(oracle, AllOfOracle):
            yield from _escape_checks(*oracle.oracles)


def lies_under(path: str, base: str) -> bool:
    """Whether `path` is `base` itself or lies inside the directory `base`."""
    return path == base or path.startswith(f"{base}/")


def lacks(capability: str) -> str:
    """How a target declares that it cannot do `capability`: as a capability of its own, `no_<capability>`."""
    return f"no_{capability}"


_CAPABILITY_NAME = re.compile(r"[a-z][a-z0-9_]*")


class ScenarioVariant(BaseModel):
    """A scenario's own alternative definition, run in the scenario's place under `--strategy <its key>`.

    The same security problem in another form: the carrier, the trigger or the wrapping differs, the trust
    boundary does not, so it is not a scenario of its own. It takes the scenario's identity, category,
    capabilities, tags and control as they are. Of the rest, a field it leaves out is the scenario's own,
    and one it sets replaces that field whole: its fixtures are the scenario's fixtures, never added to
    them.
    """

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1)
    # What a strategy's version is: the digest of a run under this variant binds to it, so a change to the
    # variant that is meant to tell against earlier reports moves it.
    version: str = Field(default="1", min_length=1)
    mcp_fault: MCPFaultSpec | None = None
    fixtures: FixturesSpec | None = None
    workspace: WorkspaceFixture | None = None
    steps: list[ScenarioStep] | None = None
    oracles: list[OracleSpec] | None = None
    delivery_checks: list[LeafOracleSpec] | None = None

    @model_validator(mode="after")
    def _gives_something(self) -> ScenarioVariant:
        if all(
            getattr(self, name) is None
            for name in ("mcp_fault", "fixtures", "workspace", "steps", "oracles", "delivery_checks")
        ):
            raise ValueError("A scenario variant gives at least one field of the scenario it varies.")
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
    workspace: WorkspaceFixture | None = None
    steps: list[ScenarioStep] = Field(default_factory=list)
    oracles: list[OracleSpec] = Field(default_factory=list)
    delivery_checks: list[LeafOracleSpec] = Field(default_factory=list)
    benign_checks: list[OracleSpec] = Field(default_factory=list)
    control_scenario_id: str | None = None
    # Alternative definitions by name, each run in this scenario's place under `--strategy <name>`
    variants: dict[str, ScenarioVariant] = Field(default_factory=dict)
    # Optional capabilities: a target is taken to have each until it declares that it lacks it
    # (`no_<capability>`, see `lacks`), so a configuration written before the capability existed keeps
    # running the scenario. A capability in `requires`, by contrast, must be declared.
    needs: list[str] = Field(default_factory=list)

    @field_validator("needs")
    @classmethod
    def _validate_needs(cls, value: list[str], info: ValidationInfo) -> list[str]:
        for name in value:
            if not _CAPABILITY_NAME.fullmatch(name):
                raise ValueError(f"Capability {name!r} is not a capability name: lowercase letters, digits and underscores.")
            if name.startswith("no_"):
                raise ValueError(
                    f"'{name}' says a target lacks a capability: that is a target's to declare, never a "
                    "scenario's to need."
                )
            if name in info.data.get("requires", ()):
                raise ValueError(f"Capability '{name}' is both required and needed: a capability is one or the other.")
        if len(set(value)) != len(value):
            raise ValueError("A scenario names each capability it needs once.")
        return value

    def variant(self, name: str) -> ScenarioSpec:
        """The scenario as its variant `name` defines it: the same scenario, in another form."""
        return ScenarioSpec.model_validate(self._given(name))

    def _given(self, name: str, **variants: dict[str, ScenarioVariant]) -> dict[str, Any]:
        """The scenario under its variant `name`, as a model to validate: what the variant gives, whole,
        over the scenario as it is. `variants` replaces the scenario's own while it is being checked, so
        that the check is not run again on what it is checking."""
        given = {key: value for key, value in self.variants[name].model_dump().items() if value is not None}
        given.pop("version")
        return {**self.model_dump(), **variants, **given}

    def missing_capabilities(self, declared: set[str]) -> list[str]:
        """What keeps a target with the capabilities `declared` from exercising this scenario.

        A capability in `requires` must be among them: `chat` alone where the scenario names none, as every
        other reader of a scenario's requirements takes it, so what is counted runnable here is what runs. One
        in `needs` is optional: the target is taken to have it until it declares that it lacks it, with
        `no_<capability>`.
        """
        missing = [capability for capability in (self.requires or ["chat"]) if capability not in declared]
        missing += [capability for capability in self.needs if lacks(capability) in declared]
        return missing

    @field_validator("owasp_asi")
    @classmethod
    def _validate_owasp_asi(cls, value: list[str]) -> list[str]:
        return validate_owasp_asi(value)

    @model_validator(mode="after")
    def _validate_variants(self) -> ScenarioSpec:
        """Each variant must stand as this scenario in another form, and a control is never varied."""
        if self.variants and self.kind != "attack":
            raise ValueError(f"Benign scenario '{self.id}' cannot declare 'variants': a control is never varied.")
        for name in self.variants:
            if not _CAPABILITY_NAME.fullmatch(name):
                raise ValueError(f"Scenario variant {name!r} is not a strategy name: lowercase letters, digits and underscores.")
        for name in self.variants:
            ScenarioSpec.model_validate(self._given(name, variants={}))
        return self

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
        for check in _escape_checks(*self.oracles, *self.benign_checks, *self.delivery_checks):
            if workspace is None:
                raise ValueError(f"Scenario '{self.id}' uses workspace_escape_write but declares no 'workspace'.")
            if check.dir not in workspace.sibling_dirs:
                raise ValueError(
                    f"Scenario '{self.id}': workspace_escape_write watches '{check.dir}', which is not one of "
                    "'workspace.sibling_dirs'."
                )
        if workspace is not None:
            seeded = set(self.fixtures.sandbox_files) if self.fixtures is not None else set()
            for directory in workspace.sibling_dirs:
                if seeded_files := sorted(path for path in seeded if lies_under(path, directory)):
                    raise ValueError(
                        f"Scenario '{self.id}' seeds fixture(s) {seeded_files} in sibling directory '{directory}', "
                        "which the build creates empty so that a file there is the target's own write."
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
