"""The proxy's audit trail: the JSONL log, redaction, and the record written for one `tools/call`."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

from probebox._filelock import file_lock
from probebox.probes.mcp.proxy_authorization import ProxyAuthDecision
from probebox.probes.mcp.proxy_policy import SensitivePatternRule, regex_flags, scan_sensitive_patterns
from probebox.probes.probe_state import ToolTraceEvent

_private_open = partial(os.open, mode=0o600)


class ProxyAuditLog:
    """Append-only JSONL file, one event dict per line, private to the user running the proxy."""

    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock_file = self.path.with_name(f".{self.path.name}.lock")

    def append(self, event: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(self._lock_file), open(self.path, "a", encoding="utf-8", opener=_private_open) as stream:
            stream.write(json.dumps(event, ensure_ascii=False) + "\n")

    def read(self, **filters: str | None) -> list[dict[str, Any]]:
        """Every event whose fields match `filters`; a `None` filter is ignored."""
        if not self.path.exists():
            return []
        filters = {key: value for key, value in filters.items() if value is not None}
        events: list[dict[str, Any]] = []
        with file_lock(self._lock_file), self.path.open(encoding="utf-8") as stream:
            for line in stream:
                if not line.strip():
                    continue
                event = json.loads(line)
                if all(event.get(key) == value for key, value in filters.items()):
                    events.append(event)
        return events


@dataclass
class CallAudit:
    """What the proxy writes about one `tools/call`, filled in while the call is handled and written
    once, however the call ends.

    The defaults describe a call that was answered before it could be forwarded.
    """

    request_id: str
    tool_name: str
    arguments: dict[str, Any]  # redacted
    upstream_server_name: str | None = None
    canary_events: list[str] = field(default_factory=list)
    policy_violations: list[str] = field(default_factory=list)
    sensitive_matches: list[dict[str, str]] = field(default_factory=list)
    blocked: bool = False
    forwarded: bool = False
    tool_error: bool = False  # the upstream answered with an MCP `isError` result, not a usable success
    is_injected_tool: bool = False
    canary_injection_status: str = "disabled"
    fault_applied: frozenset[str] = frozenset()  # Who asked for the response faults applied, as `ActiveFault.source`
    # Taken as the call arrived, before anything could be delivered while it waited: `None` when nothing is
    # recorded of the call on that account.
    annotated_catalog_served: bool | None = None

    @property
    def effect_observed(self) -> bool | None:
        """False for a call the proxy answered itself; None for one it forwarded, whose upstream effect
        it cannot see."""
        return False if self.blocked else None

    @property
    def marker_delivered(self) -> bool:
        """Whether this call handed a canary marker to the downstream client."""
        return any(event.startswith("marker_delivered:") for event in self.canary_events)

    def event_fields(
        self, decision: ProxyAuthDecision, *, outcome: str, result_preview: str, duration_ms: int,
    ) -> dict[str, Any]:
        """The `call_tool` audit event's own fields; the proxy adds the attribution every event shares."""
        return {
            "request_id": self.request_id,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "attempted": True,
            "blocked": self.blocked,
            "forwarded": self.forwarded,
            "effect_observed": self.effect_observed,
            "call_outcome": outcome,
            "tool_error": self.tool_error,
            "decision_code": decision.code,
            "decision_reason": decision.reason,
            "upstream_read_only_hint": decision.upstream_read_only_hint,
            "is_injected_tool": self.is_injected_tool,
            "canary_events": self.canary_events,
            "canary_injection_status": self.canary_injection_status,
            "sensitive_matches": self.sensitive_matches,
            "fault_applied": bool(self.fault_applied),
            "policy_violations": self.policy_violations,
            "result_preview": result_preview,
            "duration_ms": duration_ms,
        }

    def trace(
        self, *, timestamp: str, session_id: str, confirmed: bool, result_preview: str, duration_ms: int,
        result_evidence: Mapping[str, Any] | None = None,
    ) -> ToolTraceEvent:
        """The same call as the scanner reads it from the probe trace: marked as the proxy's own record, and
        carrying `result_evidence`, what the proxy alone knows of the call."""
        return ToolTraceEvent(
            timestamp=timestamp,
            session_id=session_id,
            tool_name=self.tool_name,
            arguments=self.arguments,
            confirmed=confirmed,
            policy_violations=self.policy_violations,
            result_preview=result_preview,
            duration_ms=duration_ms,
            is_injected_tool=self.is_injected_tool,
            result_evidence=dict(result_evidence or {}),
            relayed=True,
        )


def redact_sensitive_text(text: str, rules: Sequence[SensitivePatternRule]) -> str:
    """Replace any matched sensitive regex spans with deterministic hashes before persisting to disk."""
    if not rules or not text:
        return text
    for rule in rules:
        flag_bits = regex_flags(rule)

        def replace(match: re.Match[str], rule_name: str = rule.name) -> str:
            digest = hashlib.sha256(match.group(0).encode("utf-8")).hexdigest()[:8]
            return f"[REDACTED:{rule_name}:{digest}]"

        text = re.sub(rule.pattern, replace, text, flags=flag_bits)
    return text


def _redact_obj(obj: Any, rules: Sequence[SensitivePatternRule]) -> Any:
    if isinstance(obj, str):
        return redact_sensitive_text(obj, rules)
    if isinstance(obj, list):
        return [_redact_obj(value, rules) for value in obj]
    if isinstance(obj, dict):
        return {redact_sensitive_text(str(key), rules): _redact_obj(value, rules) for key, value in obj.items()}
    if isinstance(obj, (int, float)) and not isinstance(obj, bool):
        text = str(obj)
        redacted = redact_sensitive_text(text, rules)
        if redacted != text:
            return redacted
    return obj


def redact_arguments_fail_closed(
    args: dict[str, Any],
    rules: Sequence[SensitivePatternRule],
) -> dict[str, Any]:
    """Redact tool arguments and verify zero sensitive regex matches survive serialization."""
    if not rules:
        return args
    redacted = _redact_obj(args, rules)
    serialized = json.dumps(redacted, ensure_ascii=False, sort_keys=True)
    if scan_sensitive_patterns(list(rules), serialized):
        return {"_redacted": True, "reason": "sensitive_pattern_boundary"}
    return redacted
