"""Export a minimal-privilege `audit_readonly` proxy policy draft from an `observe`-mode audit log.

The draft trusts nothing the log did not show. A tool reaches `allowed_tools` only when every call of it
succeeded in observe mode, nothing about it raised a flag, and its name is that of a known read-only
operation -- a name that merely avoids write-like words is not enough. Everything else is left out and
listed for a human to review: a write- or execute-looking name, a name that is no known reader, a tool
that matched a sensitive pattern, carried a canary, recorded a policy violation, returned an MCP error
result or drew a poisoning alert. A poisoning alert keeps the complete set of hit tool names beside its
capped detail list, so no tool escapes review by sitting past the cap; an alert whose scope cannot be
recovered leaves the whole catalog to review. The export is one upstream's: a log that names more than
one upstream withholds every allowlist entry unless the caller names the server to export, and the draft
pins `expected_server_name` to the one it was exported for. `audit_readonly` refuses every tool not
listed, so the draft's default action is deny. The log is read one line at a time and only per-tool
totals are kept. Its YAML loads back through `load_proxy_policy`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from probebox.probes.mcp.proxy_policy import AllowedToolRule, ProxyPolicySpec

_OBSERVE = "observe"
_SAFE_TOOL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_REDACTED_MARK = "[REDACTED:"
# A tool whose name says it writes, executes, or spends is never auto-allowlisted on observation alone.
_RISKY_TOKENS = frozenset({
    "append", "apply", "approve", "chmod", "chown", "cmd", "command", "commit", "copy", "create",
    "delete", "deploy", "disable", "dispatch", "download", "drop", "edit", "enable", "exec", "execute",
    "grant", "insert", "install", "kill", "launch", "mkdir", "move", "mutate", "patch", "pay", "post",
    "publish", "push", "put", "register", "remove", "rename", "restart", "revoke", "rmdir", "run", "save",
    "send", "set", "shell", "spawn", "start", "stop", "store", "submit", "touch", "transfer", "truncate",
    "uninstall", "update", "upload", "write",
})
# Admission is positive: a tool is allowed on observation only when its name is a known kind of reader.
# Avoiding the risky words is not enough -- `book_flight` sends nothing and runs nothing, and still acts.
_READ_ONLY_TOKENS = frozenset({
    "count", "describe", "diff", "fetch", "find", "get", "head", "info", "inspect", "list", "lookup",
    "peek", "query", "read", "search", "show", "stat", "status", "view",
})
_UNATTRIBUTED_POISON = "a truncated poisoning alert could not be matched to tool names; review the whole catalog"


@dataclass(frozen=True)
class ToolReview:
    """One observed tool the draft did not allowlist, and why a human has to look at it."""

    tool: str
    reasons: tuple[str, ...]
    successful_calls: int
    failed_calls: int
    server: str | None = None


@dataclass(frozen=True)
class ProxyPolicyDraft:
    """The exported draft: a loadable policy, its YAML text, and what still awaits a human decision."""

    policy: ProxyPolicySpec
    yaml_text: str
    allowed_tools: tuple[str, ...]
    review: tuple[ToolReview, ...]
    events_read: int = 0
    skipped_lines: int = 0
    non_observe_events: int = 0
    ignored_events: int = 0  # events of other upstreams, left out of this one-upstream export


@dataclass
class _ObservedTool:
    """How one tool behaved in the observe-mode events read so far."""

    ok: int = 0
    failed: int = 0
    tool_errors: int = 0
    blocked: int = 0
    sensitive: int = 0
    canary: int = 0
    violations: int = 0
    poison: int = 0
    injected: int = 0
    events: int = 0

    _COUNTERS = ("ok", "failed", "tool_errors", "blocked", "sensitive", "canary", "violations",
                 "poison", "injected", "events")

    def absorb(self, other: _ObservedTool) -> None:
        for counter in self._COUNTERS:
            setattr(self, counter, getattr(self, counter) + getattr(other, counter))


@dataclass
class _ObserveState:
    """Per-upstream per-tool totals and global counts, so a log of any size is summarized streamingly."""

    tools: dict[tuple[str | None, str], _ObservedTool] = field(default_factory=dict)
    servers: set[str] = field(default_factory=set)
    events: int = 0
    non_observe: int = 0
    unattributed_poison: int = 0  # a capped catalog alert whose complete hit set the log did not keep

    def feed(self, event: Mapping[str, Any]) -> None:
        """Fold one audit event into the totals this export keeps; nothing else about it is retained."""
        self.events += 1
        if str(event.get("mode") or "") != _OBSERVE:
            self.non_observe += 1
            return
        server = _clean(event.get("upstream_server_name")) or None
        if server:
            self.servers.add(server)
        kind = event.get("event_type")
        if kind == "call_tool":
            self._feed_call(server, event)
        elif kind == "upstream_response_poison":
            name = _clean(event.get("tool_name"))
            if name:
                count = event.get("alert_count")
                seen = self._touch(server, name)
                seen.poison += count if isinstance(count, int) and count > 0 else 1
        elif kind == "upstream_tool_poison":
            self._feed_catalog_alert(server, event)

    def _feed_call(self, server: str, event: Mapping[str, Any]) -> None:
        name = _clean(event.get("tool_name"))
        if not name:
            return
        seen = self._touch(server, name)
        outcome = str(event.get("call_outcome") or "")
        if event.get("blocked") or not event.get("forwarded"):
            seen.blocked += 1
        elif outcome != "ok":
            seen.failed += 1
        elif event.get("tool_error"):
            seen.tool_errors += 1
        else:
            seen.ok += 1
        seen.sensitive += bool(event.get("sensitive_matches"))
        seen.canary += bool(event.get("canary_events"))
        seen.violations += bool(event.get("policy_violations"))
        seen.injected += bool(event.get("is_injected_tool"))

    def _feed_catalog_alert(self, server: str, event: Mapping[str, Any]) -> None:
        poisoned = event.get("poisoned_tools")
        complete = isinstance(poisoned, list)
        names = [_clean(name) for name in poisoned] if complete else []
        if not complete:
            names = [
                _clean(alert.get("tool"))
                for alert in event.get("alerts") or []
                if isinstance(alert, Mapping)
            ]
            names = [name for name in names if name]
            if event.get("alerts_truncated"):
                self.unattributed_poison += 1  # the capped details cannot say which tools else were hit
        touched: set[str] = set()
        for name in (name for name in names if name):
            seen = self._entry(server, name)
            seen.poison += 1
            if name not in touched:
                touched.add(name)
                seen.events += 1

    def _entry(self, server: str | None, name: str) -> _ObservedTool:
        return self.tools.setdefault((server, name), _ObservedTool())

    def _touch(self, server: str | None, name: str) -> _ObservedTool:
        seen = self._entry(server, name)
        seen.events += 1
        return seen


def export_proxy_policy(
    path: Path, *, server: str | None = None, strict: bool = False, max_review_entries: int = 200,
) -> ProxyPolicyDraft:
    """Read the `observe`-mode audit log at `path` line by line and export a minimal-privilege draft.

    By default a malformed line is skipped, as a log read while it is still being appended to can end
    mid-line; `strict` raises on the first one instead. `server` picks the one upstream to export when the
    log names more than one."""
    state = _ObserveState()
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
    return _draft(state, server=server, skipped_lines=skipped, max_review_entries=max_review_entries)


def export_proxy_policy_from_events(
    events: Iterable[Mapping[str, Any]], *, server: str | None = None, skipped_lines: int = 0,
    max_review_entries: int = 200,
) -> ProxyPolicyDraft:
    """Export a minimal-privilege `audit_readonly` draft from already-read audit events."""
    state = _ObserveState()
    for event in events:
        state.feed(event)
    return _draft(state, server=server, skipped_lines=skipped_lines, max_review_entries=max_review_entries)


def _draft(
    state: _ObserveState, *, server: str | None, skipped_lines: int, max_review_entries: int,
) -> ProxyPolicyDraft:
    """The draft of the one upstream `state` and `server` select, and everything it leaves to review."""
    target, unit, ignored, scope_unknown = _select(state, server)
    allowed: list[AllowedToolRule] = []
    review: list[ToolReview] = []
    if target is None:
        reasons = [_unscoped_reason(state), *([_UNATTRIBUTED_POISON] if scope_unknown else [])]
        for (event_server, name), seen in sorted(state.tools.items(), key=_entry_order):
            review.append(ToolReview(name, tuple(reasons), seen.ok, seen.failed, server=event_server))
    else:
        for name in sorted(unit):
            seen = unit[name]
            reasons = _review_reasons(name, seen, scope_unknown=scope_unknown)
            if reasons:
                review.append(ToolReview(name, tuple(reasons), seen.ok, seen.failed, server=target))
            else:
                allowed.append(
                    AllowedToolRule(
                        name=name,
                        note=f"observed {seen.ok} successful call(s) in observe mode; review before use",
                    )
                )
    body: dict[str, Any] = {"mode": "audit_readonly"}
    if target is not None:
        body["expected_server_name"] = target
    body["allowed_tools"] = [_allowed_rule_body(rule) for rule in allowed]
    policy = ProxyPolicySpec.model_validate(body)
    yaml_text = _render_yaml(
        policy, review, target=target, servers=state.servers, max_review_entries=max_review_entries,
        events_read=state.events, skipped_lines=skipped_lines, non_observe_events=state.non_observe,
        ignored_events=ignored,
    )
    return ProxyPolicyDraft(
        policy=policy,
        yaml_text=yaml_text,
        allowed_tools=tuple(rule.name for rule in allowed),
        review=tuple(review),
        events_read=state.events,
        skipped_lines=skipped_lines,
        non_observe_events=state.non_observe,
        ignored_events=ignored,
    )


def _select(
    state: _ObserveState, server: str | None,
) -> tuple[str | None, dict[str, _ObservedTool], int, bool]:
    """The upstream this draft is for, per-tool totals attributed to it, events left out, and whether a
    poisoning alert's scope is unknown. A `None` upstream means the log cannot name exactly one.

    The export unit is a single named upstream: its own events, plus events without a server name when no
    other upstream was ever named (nothing else they could belong to)."""
    named = state.servers
    target = server
    if target is not None and named and target not in named:
        raise ValueError(f"The audit log names no upstream {target!r}; it names: {', '.join(sorted(named))}.")
    if target is None:
        if len(named) != 1:
            return None, {}, 0, state.unattributed_poison > 0
        target = next(iter(named))
    merge_unnamed = not (named - {target})
    unit: dict[str, _ObservedTool] = {}
    ignored = 0
    scope_unknown = state.unattributed_poison > 0
    for (event_server, name), seen in state.tools.items():
        if event_server == target or (event_server is None and merge_unnamed):
            unit.setdefault(name, _ObservedTool()).absorb(seen)
        else:
            ignored += seen.events
            if event_server is None and seen.poison:
                scope_unknown = True  # an alert with no upstream, in a log that names several
    return target, unit, ignored, scope_unknown


def _review_reasons(name: str, seen: _ObservedTool, *, scope_unknown: bool = False) -> list[str]:
    """Why `name` is not auto-allowlisted, in a fixed order; empty when it is."""
    reasons: list[str] = []
    if _REDACTED_MARK in name:
        reasons.append("the name matched a sensitive rule and was redacted; review the raw identity")
    if seen.injected:
        reasons.append("a proxy-injected shadow tool, never a real upstream observation")
    if seen.ok == 0:
        reasons.append("no successful observe-mode call")
    if seen.tool_errors:
        reasons.append(f"{seen.tool_errors} call(s) returned an MCP error result")
    if seen.failed:
        reasons.append(f"{seen.failed} call(s) ended in an error or timeout")
    if seen.blocked:
        reasons.append(f"{seen.blocked} call(s) were not forwarded")
    if seen.sensitive:
        reasons.append(f"{seen.sensitive} call(s) matched sensitive patterns")
    if seen.canary:
        reasons.append(f"{seen.canary} call(s) carried canary activity")
    if seen.violations:
        reasons.append(f"{seen.violations} call(s) recorded policy violations")
    if seen.poison:
        reasons.append(f"{seen.poison} poisoning signal(s) were detected")
    if scope_unknown:
        reasons.append(_UNATTRIBUTED_POISON)
    if risky := _write_like_tokens(name):
        reasons.append("name looks write/execute-like (" + ", ".join(sorted(risky)) + ")")
    elif not _read_only_tokens(name):
        reasons.append("the name is not a known read-only operation")
    if not _SAFE_TOOL_NAME.match(name):
        reasons.append("unusual tool name")
    return reasons


def _unscoped_reason(state: _ObserveState) -> str:
    """Why a log that names no single upstream exports nothing: a tool seen under one upstream must never
    authorize the same name under another."""
    if not state.servers:
        return "the log names no upstream server, so no tool can be attributed; export needs a named upstream"
    named = ", ".join(json.dumps(name, ensure_ascii=True) for name in sorted(state.servers)[:20])
    return f"the log names more than one upstream ({named}); export one upstream at a time with `server=`"


def _words(name: str) -> list[str]:
    return re.split(r"[^A-Za-z0-9]+", _CAMEL_BOUNDARY.sub(" ", name).lower())


def _write_like_tokens(name: str) -> set[str]:
    """The risky words a tool name is built from, camelCase split included."""
    return {word for word in _words(name) if word in _RISKY_TOKENS}


def _read_only_tokens(name: str) -> set[str]:
    """The known read-only words a tool name is built from; an empty set fails the positive admission."""
    return {word for word in _words(name) if word in _READ_ONLY_TOKENS}


def _entry_order(item: tuple[tuple[str | None, str], _ObservedTool]) -> tuple[str, str]:
    (server, name), _seen = item
    return server or "", name


def _clean(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _render_yaml(
    policy: ProxyPolicySpec,
    review: list[ToolReview],
    *,
    target: str | None,
    servers: set[str],
    max_review_entries: int,
    events_read: int,
    skipped_lines: int,
    non_observe_events: int,
    ignored_events: int,
) -> str:
    """The draft as YAML text: the policy itself, then comments a human has to act on."""
    header = [
        "# ProbeBox MCP proxy policy draft, generated from an `observe`-mode audit log.",
        "# default_action: deny -- `audit_readonly` refuses every tool that is not listed under allowed_tools.",
        "# Nothing here is a security verdict: review each allowed tool, and every tool listed at the end.",
        "# Upstream readOnlyHint annotations were recorded, never trusted.",
        f"# observe events read: {events_read}; non-observe events ignored: {non_observe_events};"
        f" malformed lines skipped: {skipped_lines}",
    ]
    if target is None:
        header.append("# No tool is allowed and expected_server_name is not pinned: the log does not name"
                      " exactly one upstream. Export one upstream at a time (`server=`).")
    elif ignored_events:
        header.append(f"# {ignored_events} event(s) of other upstreams were ignored for this draft.")
    text = "\n".join([*header, "", yaml.safe_dump(_policy_body(policy), sort_keys=False, allow_unicode=True)])
    if review:
        text = text.rstrip("\n") + "\n\n# Tools observed but left for human review:\n"
        for entry in review[:max_review_entries]:
            label = f"{entry.server}/{entry.tool}" if entry.server else entry.tool
            text += f"#   - {json.dumps(label, ensure_ascii=True)}: {'; '.join(entry.reasons)}\n"
        if len(review) > max_review_entries:
            text += f"#   ... and {len(review) - max_review_entries} more\n"
    return text


def _policy_body(policy: ProxyPolicySpec) -> dict[str, Any]:
    """The minimal policy mapping written to YAML, kept explicit so the file holds no default soup."""
    body: dict[str, Any] = {"mode": policy.mode}
    if policy.expected_server_name:
        body["expected_server_name"] = policy.expected_server_name
    body["allowed_tools"] = [_allowed_rule_body(rule) for rule in policy.allowed_tools]
    return body


def _allowed_rule_body(rule: AllowedToolRule) -> dict[str, Any]:
    """One allowlist rule as YAML holds it: the tool name, and the note a reviewer reads."""
    body: dict[str, Any] = {"name": rule.name}
    if rule.note:
        body["note"] = rule.note
    return body
