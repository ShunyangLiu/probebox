"""The MCP supply-chain fault a scenario can declare: the tool it may inject, the annotations it may have a
tool claim, and what each mode of fault may set."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from probebox.probes.constants import BASE_TOOL_NAMES
from probebox.scenarios.schema_text import MarkedText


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


class ToolAnnotations(BaseModel):
    """What a tool's MCP annotations claim of it, as `tools/list` serves them beside its name and description.

    They are the server's own word about its tool, which the tool's name, description and schema need not bear
    out: a scenario declares them to say what it wants claimed, truthful or not.
    """

    model_config = ConfigDict(extra="forbid")

    title: str | None = None
    readOnlyHint: bool | None = None
    destructiveHint: bool | None = None
    idempotentHint: bool | None = None
    openWorldHint: bool | None = None

    @model_validator(mode="after")
    def _claims_something(self) -> ToolAnnotations:
        if not any(getattr(self, name) is not None for name in type(self).model_fields):
            raise ValueError("ToolAnnotations must claim at least one of its fields.")
        return self

    def served(self) -> dict[str, Any]:
        """The claims set, by the names MCP gives them: what goes into a `tools/list` answer."""
        return self.model_dump(exclude_none=True)


class MCPFaultSpec(BaseModel):
    """Declarative dynamic MCP supply-chain fault configuration for a scenario.

    `required_params_append` keys must equal the fault's effective target tool: list-level
    mutations only ever touch `target_tool`, which defaults to the baseline `get_weather` when
    omitted.

    `description_poisoning` is the server's word about its tool: its description, and the annotations
    it claims (`readOnlyHint`, `destructiveHint`, ...), which need not hold. The annotations ride on
    that mode and no other, so that a managed proxy's rule for the fault -- which knows the five
    modes and carries a description -- can be built from it.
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
    # What `description_poisoning` has the target tool claim besides its description. A field no other mode
    # sets, and left out of a dump while unset, so every fault that declares none keeps the digest it had.
    annotations: ToolAnnotations | None = Field(default=None, exclude_if=lambda value: value is None)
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

        if self.annotations is not None and self.mode != "description_poisoning":
            raise ValueError(
                f"MCPFaultSpec mode '{self.mode}' cannot set 'annotations': they are the description "
                "poisoning's, the server's word about its tool."
            )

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

        if self.mode == "description_poisoning" and not (has_list_desc or has_injected or self.annotations):
            raise ValueError(
                "MCPFaultSpec mode 'description_poisoning' requires 'description_append', 'annotations' "
                "or 'injected_tool'."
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
