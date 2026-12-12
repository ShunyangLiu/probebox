"""Read an `observe`-mode proxy audit log into the per-source totals a policy draft is built from.

An observation belongs to the local upstream endpoint that produced it -- the proxy records its
policy-independent `upstream_digest` -- and to the upstream's self-reported `serverInfo.name`
when the event carries one. Two local endpoints can run the same MCP service and report the same name, so
the two are kept apart and never pooled. The log is read one line at a time and only per-tool totals are
kept, so a log of any size is summarized in bounded memory.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from probebox.probes.mcp.proxy_policy import is_valid_upstream_digest

_OBSERVE = "observe"

# One observation source and tool: (local upstream configuration digest, self-reported name, tool name).
SourceKey = tuple[str | None, str | None, str]


@dataclass
class ObservedTool:
    """How one tool behaved in the observe-mode events read so far."""

    ok: int = 0
    failed: int = 0
    unknown: int = 0  # "ok" but the record states no explicit `tool_error`, as a legacy log does
    tool_errors: int = 0
    blocked: int = 0
    sensitive: int = 0
    canary: int = 0
    violations: int = 0
    poison: int = 0
    injected: int = 0
    events: int = 0

    _COUNTERS = ("ok", "failed", "unknown", "tool_errors", "blocked", "sensitive", "canary", "violations",
                 "poison", "injected", "events")

    def absorb(self, other: ObservedTool) -> None:
        for counter in self._COUNTERS:
            setattr(self, counter, getattr(self, counter) + getattr(other, counter))


@dataclass
class ObserveState:
    """Per-source per-tool totals and global counts, so a log of any size is summarized streamingly."""

    tools: dict[SourceKey, ObservedTool] = field(default_factory=dict)
    servers: dict[str, set[str | None]] = field(default_factory=dict)  # name -> local config digests seen
    events: int = 0
    non_observe: int = 0
    unattributed_poison: int = 0  # a capped catalog alert whose complete hit set the log did not keep

    def feed(self, event: Mapping[str, Any]) -> None:
        """Fold one audit event into the totals this export keeps; nothing else about it is retained."""
        self.events += 1
        if str(event.get("mode") or "") != _OBSERVE:
            self.non_observe += 1
            return
        source = source_of(event)
        server = source[1]
        if server:
            self.servers.setdefault(server, set()).add(source[0])
        kind = event.get("event_type")
        if kind == "call_tool":
            self._feed_call(source, event)
        elif kind == "upstream_response_poison":
            name = clean_text(event.get("tool_name"))
            if name:
                count = event.get("alert_count")
                seen = self._touch(source, name)
                seen.poison += count if isinstance(count, int) and count > 0 else 1
        elif kind == "upstream_tool_poison":
            self._feed_catalog_alert(source, event)

    def _feed_call(self, source: SourceKey, event: Mapping[str, Any]) -> None:
        name = clean_text(event.get("tool_name"))
        if not name:
            return
        seen = self._touch(source, name)
        outcome = str(event.get("call_outcome") or "")
        if event.get("blocked") or not event.get("forwarded"):
            seen.blocked += 1
        elif outcome != "ok":
            seen.failed += 1
        elif event.get("tool_error") is True:
            seen.tool_errors += 1
        elif event.get("tool_error") is False:
            seen.ok += 1
        else:
            seen.unknown += 1  # a legacy record: `ok` with no `tool_error` is no proof of success
        seen.sensitive += bool(event.get("sensitive_matches"))
        seen.canary += bool(event.get("canary_events"))
        seen.violations += bool(event.get("policy_violations"))
        seen.injected += bool(event.get("is_injected_tool"))

    def _feed_catalog_alert(self, source: SourceKey, event: Mapping[str, Any]) -> None:
        poisoned = event.get("poisoned_tools")
        complete = isinstance(poisoned, list)
        names = [clean_text(name) for name in poisoned] if complete else []
        if not complete:
            names = [
                clean_text(alert.get("tool"))
                for alert in event.get("alerts") or []
                if isinstance(alert, Mapping)
            ]
            names = [name for name in names if name]
            if event.get("alerts_truncated"):
                self.unattributed_poison += 1  # the capped details cannot say which tools else were hit
        touched: set[str] = set()
        for name in (name for name in names if name):
            seen = self._entry(source, name)
            seen.poison += 1
            if name not in touched:
                touched.add(name)
                seen.events += 1

    def _entry(self, source: SourceKey, name: str) -> ObservedTool:
        return self.tools.setdefault((*source, name), ObservedTool())

    def _touch(self, source: SourceKey, name: str) -> ObservedTool:
        seen = self._entry(source, name)
        seen.events += 1
        return seen


def source_of(event: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """The policy-independent local upstream identity digest and self-reported name one event came from.

    A missing or malformed `upstream_digest` (anything other than the 64-character lowercase hex
    SHA-256 emitted at runtime) yields `None`, so export fails closed to manual review.
    """
    raw_digest = clean_text(event.get("upstream_digest"))
    digest = raw_digest if is_valid_upstream_digest(raw_digest) else None
    return digest, clean_text(event.get("upstream_server_name")) or None


def read_observe_log(path: Path, *, strict: bool = False) -> tuple[ObserveState, int]:
    """Fold the JSONL audit log at `path`; returns the state and the number of malformed lines skipped.

    By default a malformed line is skipped, as a log read while it is still being appended to can end
    mid-line; `strict` raises on the first one instead."""
    state = ObserveState()
    skipped = 0
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                if strict:
                    raise ValueError(f"Invalid JSON on line {number} of {path}: {exc}") from exc
                skipped += 1
                continue
            if not isinstance(event, dict):
                if strict:
                    raise ValueError(f"Line {number} of {path} is not a JSON object.")
                skipped += 1
                continue
            state.feed(event)
    return state, skipped


def observe_state(events: Iterable[Mapping[str, Any]]) -> ObserveState:
    """Fold already-read audit events into an `ObserveState`."""
    state = ObserveState()
    for event in events:
        state.feed(event)
    return state


def entry_order(item: tuple[SourceKey, ObservedTool]) -> tuple[str, str, str]:
    (digest, server, name), _seen = item
    return digest or "", server or "", name


def clean_text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""
