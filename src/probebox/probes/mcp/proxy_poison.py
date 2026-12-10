"""Static poisoning signals in what an upstream MCP server says: its tool descriptions and responses.

The text rules of the Skill audit (`probebox.skills.audit.scan_text`) read untrusted upstream text for
prompt-injection, hidden-instruction and dangerous-command patterns. An alert says which rule matched,
where, and nothing of the text itself: the poisoned description or response is never written to the
audit log, so nothing it carries can leak with the alert.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from probebox.skills.audit import load_rules, scan_text

_MAX_ALERTS = 200
_MAX_SCHEMA_DEPTH = 8


@lru_cache(maxsize=1)
def _text_rules() -> dict:
    """The declarative Skill text rules, loaded once: they are static data shipped with the package."""
    return load_rules()


@dataclass(frozen=True)
class PoisonScan:
    """What one scan found: the capped alerts, whether they were cut, how many there were in all, and the
    complete set of tool names that produced at least one -- a hit past the detail cap is still in `tools`."""

    alerts: tuple[dict[str, Any], ...] = ()
    truncated: bool = False
    total: int = 0
    tools: frozenset[str] = frozenset()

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


def scan_response_text(tool_name: str, text: str, *, structured: Any = None) -> PoisonScan:
    """Poisoning signals in one upstream `tools/call` response body: its text content and, when the result
    carries one, its structured content -- a valid result may answer through that alone."""
    alerts = [{"tool": tool_name, "field": "response", **alert} for alert in _scan(tool_name, text)]
    if structured is not None:
        alerts.extend(
            {"tool": tool_name, "field": "structured_content", **alert}
            for alert in _scan(tool_name, _as_text(structured))
        )
    return _capped(alerts)


def _as_text(structured: Any) -> str:
    """A structured result as text the rules can read; anything not JSON-serializable is read as it prints."""
    try:
        return json.dumps(structured, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(structured)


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
    if isinstance(schema, Mapping):
        fields.extend(_schema_fields(schema, "input_schema", label="input_schema.description"))
    return fields


def _schema_fields(
    schema: Mapping[str, Any], path: str, *, label: str | None = None, depth: int = 0,
) -> list[tuple[str, str]]:
    """Every description in a JSON Schema subtree -- nested object properties and array items included --
    named by its path (`label` renames the label this schema's own description gets). A schema nested past
    a sane tool schema is cut rather than walked."""
    if depth > _MAX_SCHEMA_DEPTH:
        return []
    fields: list[tuple[str, str]] = []
    description = schema.get("description")
    if isinstance(description, str) and description.strip():
        fields.append((label or path, description))
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        for name, subschema in properties.items():
            if isinstance(subschema, Mapping):
                fields.extend(_schema_fields(subschema, f"{path}.properties.{name}", depth=depth + 1))
    items = schema.get("items")
    if isinstance(items, Mapping):
        fields.extend(_schema_fields(items, f"{path}.items", depth=depth + 1))
    return fields


def _capped(alerts: list[dict[str, Any]]) -> PoisonScan:
    tools = frozenset(name for name in (str(alert.get("tool") or "") for alert in alerts) if name)
    return PoisonScan(tuple(alerts[:_MAX_ALERTS]), len(alerts) > _MAX_ALERTS, len(alerts), tools)
