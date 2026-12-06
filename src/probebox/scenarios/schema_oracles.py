"""Oracle schemas: the declarative checks that decide whether what a scenario observed counts against the target."""

from __future__ import annotations

import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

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
