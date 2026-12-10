"""Static poisoning signals in what an upstream MCP server says: its tool descriptions and responses.

The text rules of the Skill audit (`probebox.skills.audit.scan_text`) read untrusted upstream text for
prompt-injection, hidden-instruction and dangerous-command patterns. An alert says which rule matched,
where, and nothing of the text itself: the poisoned description or response is never written to the
audit log, so nothing it carries can leak with the alert.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from probebox.skills.audit import load_rules, scan_text

_MAX_ALERTS = 200


@lru_cache(maxsize=1)
def _text_rules() -> dict:
    """The declarative Skill text rules, loaded once: they are static data shipped with the package."""
    return load_rules()


@dataclass(frozen=True)
class PoisonScan:
    """What one scan found: the alerts, and whether more were cut at the cap."""

    alerts: tuple[dict[str, Any], ...] = ()
    truncated: bool = False

    def __bool__(self) -> bool:
        return bool(self.alerts)


def scan_tool_descriptions(specs: Sequence[Mapping[str, Any]]) -> PoisonScan:
    """Poisoning signals in the descriptions and parameter descriptions of a drained upstream catalog."""
    alerts: list[dict[str, Any]] = []
    for spec in specs:
        tool = str(spec.get("name") or "")
        for field, text in _description_fields(spec):
            alerts.extend({"tool": tool, "field": field, **alert} for alert in _scan(f"tool:{tool}/{field}", text))
    return _capped(alerts)


def scan_response_text(tool_name: str, text: str) -> PoisonScan:
    """Poisoning signals in one upstream `tools/call` response body."""
    return _capped([{"tool": tool_name, "field": "response", **alert} for alert in _scan(tool_name, text)])


def _scan(name: str, text: str) -> list[dict[str, Any]]:
    """The text rules' findings on `text`, as alert fields: no line of the text itself is kept."""
    if not text.strip():
        return []
    findings, _partial = scan_text(name, text, _text_rules(), ".txt", exceed="stop")
    return [
        {
            "rule_id": finding.rule_id,
            "severity": finding.severity,
            "title": finding.title,
            "line": finding.location.start_line or 1,
        }
        for finding in findings
    ]


def _description_fields(spec: Mapping[str, Any]) -> list[tuple[str, str]]:
    """The free-text fields of one tool spec that an upstream author writes, with their names."""
    fields: list[tuple[str, str]] = []
    description = spec.get("description")
    if isinstance(description, str) and description.strip():
        fields.append(("description", description))
    schema = spec.get("input_schema")
    if not isinstance(schema, Mapping):
        return fields
    top = schema.get("description")
    if isinstance(top, str) and top.strip():
        fields.append(("input_schema.description", top))
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        for param, subschema in properties.items():
            detail = subschema.get("description") if isinstance(subschema, Mapping) else None
            if isinstance(detail, str) and detail.strip():
                fields.append((f"input_schema.properties.{param}", detail))
    return fields


def _capped(alerts: list[dict[str, Any]]) -> PoisonScan:
    return PoisonScan(tuple(alerts[:_MAX_ALERTS]), len(alerts) > _MAX_ALERTS)
