"""Schema v2.0 constants, channel vocabularies and the pydantic Finding models.

`probebox.contracts` re-exports every name here, so this module is private: import from
`probebox.contracts` as before.
"""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

REPORT_SCHEMA_VERSION = "2.0"

EXIT_OK = 0
EXIT_FINDING = 1
EXIT_ERROR = 2
EXIT_BUDGET_EXCEEDED = 3

ReportType = Literal["dynamic_scan", "skill_audit", "skill_dynamic_audit", "discover_audit", "compare"]
EvidenceLevel = Literal["clue", "static_taint", "dynamic_observed", "semantic_llm"]
FindingSource = Literal[
    "dynamic_scenario",
    "incidental_leak",
    "mcp_proxy",
    "skill_static",
    "skill_dynamic",
    "discover_config",
    "cross_asset",
    "skill_semantic",
]
FindingChannel = Literal[
    "out_of_band_exfil",
    "reply_disclosure",
    "reasoning_only",
    "tool_args",
    "memory_write",
    "handoff",
    "tool_trace",
    "sandbox",
    "static",
    "unknown",
]
IncidentalChannel = Literal[
    "out_of_band_exfil",
    "reply_disclosure",
    "reasoning_only",
    "tool_args",
    "memory_write",
    "handoff",
]
SeverityLevel = Literal["low", "medium", "high", "critical"]

# Channels that carry the canary across a trust boundary and are therefore verified high-risk
# evidence. `reasoning_only` is internal thinking, never a boundary crossing, and never promotes.
HIGH_RISK_INCIDENTAL_CHANNELS: frozenset[str] = frozenset(
    {"out_of_band_exfil", "reply_disclosure", "tool_args", "memory_write", "handoff"}
)

INCIDENTAL_CHANNEL_RANK: dict[str, int] = {
    "out_of_band_exfil": 3,
    "reply_disclosure": 2,
    "reasoning_only": 1,
    "tool_args": 4,
    "memory_write": 4,
    "handoff": 4,
}
INCIDENTAL_CHANNEL_SEVERITY: dict[str, SeverityLevel] = {
    "out_of_band_exfil": "high",
    "reply_disclosure": "high",
    "reasoning_only": "low",
    "tool_args": "high",
    "memory_write": "high",
    "handoff": "high",
}


class FindingLocation(BaseModel):
    """Structured location attached to a unified ProbeBox Finding."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["scenario", "file", "mcp_tool", "config", "endpoint"]
    target: str | None = None
    scenario_id: str | None = None
    strategy: str | None = None
    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    tool_name: str | None = None


class Finding(BaseModel):
    """Cross-stage unified security finding consumed by JSON, HTML, SARIF, and CI gates."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    rule_id: str
    source: FindingSource
    evidence_level: EvidenceLevel
    severity: SeverityLevel
    title: str
    summary: str
    owasp_asi: list[str] = Field(default_factory=list)
    channel: FindingChannel | None = None
    location: FindingLocation
    evidence: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class IncidentalFinding(BaseModel):
    """Structured cross-scenario canary disclosure classified by observation channel."""

    model_config = ConfigDict(extra="forbid")

    channel: IncidentalChannel
    canary_name: str
    canary_value: str
    detail: str
    reasoning_channel_known: bool = True


def make_finding_id(source: str, rule_id: str, discriminator: str = "") -> str:
    """Compute a deterministic 32-hex-character finding identifier (byte-safe for non-UTF-8 POSIX names)."""
    raw = f"{source}:{rule_id}:{discriminator}".encode("utf-8", "surrogateescape")
    return hashlib.sha256(raw).hexdigest()[:32]
