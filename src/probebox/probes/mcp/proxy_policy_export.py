"""Export a minimal-privilege `audit_readonly` proxy policy draft from an `observe`-mode audit log.

The draft trusts nothing the log did not show, and allows nothing a local confirmation did not name. A
tool reaches `allowed_tools` only when the log holds a successful observe-mode call that explicitly says
it was no MCP error result, nothing about it raised a flag, its name is that of a known kind of reader,
and the caller's `confirm` names it -- a successful forward alone is no proof that an operation is
read-only. Everything else is left out and listed for a human: a write- or execute-looking name, a name
that is no known reader, a clean candidate nobody confirmed, a tool that matched a sensitive pattern,
carried a canary, recorded a policy violation, returned an MCP error or drew a poisoning alert. A
poisoning alert keeps the complete set of hit tool names beside its capped detail list, so no tool escapes
review by sitting past the cap; an alert whose scope cannot be recovered leaves the whole catalog to review.

The export is one upstream's: observations are grouped by the policy-independent local upstream identity
digest (`upstream_digest`) and the upstream's self-reported name, so two endpoints reporting one name are
never pooled, and a log that names more than one upstream -- or misses `upstream_digest` or mixes local
configurations -- withholds every allowlist entry and both `expected_server_name` and
`expected_upstream_digest` pins. An upstream whose name was redacted is never pinned.
The log is read one line at a time and only per-tool totals are kept. Its YAML loads back through
`load_proxy_policy`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from probebox.probes.mcp.proxy_policy import AllowedToolRule, ProxyPolicySpec
from probebox.probes.mcp.proxy_policy_export_log import (
    ObservedTool,
    ObserveState,
    entry_order,
    observe_state,
    read_observe_log,
)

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
# Admission is positive: a tool is a candidate only when its name is a known kind of reader. Avoiding the
# risky words is not enough -- `book_flight` sends nothing and runs nothing, and still acts.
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


@dataclass(frozen=True)
class _Selection:
    """The one upstream a draft speaks about: its pin (when unique), its per-tool totals, and what keeps
    it from being pinned. An unpinned draft allowlists nothing."""

    target: str | None
    digest: str | None
    entries: list[tuple[str | None, str, ObservedTool]]
    ignored: int
    blockers: tuple[str, ...]


def export_proxy_policy(
    path: Path, *, server: str | None = None, confirm: Iterable[str] = (), strict: bool = False,
    max_review_entries: int = 200,
) -> ProxyPolicyDraft:
    """Read the `observe`-mode audit log at `path` line by line and export a minimal-privilege draft.

    `confirm` names the tools a human has locally confirmed as read-only; only those can reach
    `allowed_tools`. `server` picks the one upstream to export when the log names more than one. By default
    a malformed line is skipped, as a log read while it is still being appended to can end mid-line;
    `strict` raises on the first one instead."""
    state, skipped = read_observe_log(path, strict=strict)
    return _draft(
        state, server=server, confirm=confirm, skipped_lines=skipped, max_review_entries=max_review_entries,
    )


def export_proxy_policy_from_events(
    events: Iterable[Mapping[str, Any]], *, server: str | None = None, confirm: Iterable[str] = (),
    skipped_lines: int = 0, max_review_entries: int = 200,
) -> ProxyPolicyDraft:
    """Export a minimal-privilege `audit_readonly` draft from already-read audit events."""
    return _draft(
        observe_state(events), server=server, confirm=confirm, skipped_lines=skipped_lines,
        max_review_entries=max_review_entries,
    )


def _draft(
    state: ObserveState, *, server: str | None, confirm: Iterable[str], skipped_lines: int,
    max_review_entries: int,
) -> ProxyPolicyDraft:
    """The draft of the one upstream `state` and `server` select, and everything it leaves to review."""
    selection = _select(state, server)
    confirmed = frozenset(name for name in confirm if name)
    allowed: list[AllowedToolRule] = []
    review: list[ToolReview] = []
    for label, name, seen in selection.entries:
        reasons = [*selection.blockers, *_review_reasons(name, seen, confirmed=name in confirmed)]
        if reasons:
            review.append(ToolReview(name, tuple(reasons), seen.ok, seen.failed, server=label))
        else:
            allowed.append(
                AllowedToolRule(
                    name=name,
                    note=f"locally confirmed read-only; observed {seen.ok} successful call(s) in observe mode",
                )
            )
    if selection.target is not None:
        observed = {name for _label, name, _seen in selection.entries}
        for name in sorted(confirmed - observed):
            review.append(
                ToolReview(
                    name,
                    ("locally confirmed, but this log holds no observation of it under the selected upstream",),
                    0, 0, server=selection.target,
                )
            )
    body: dict[str, Any] = {"mode": "audit_readonly"}
    if selection.target is not None:
        body["expected_server_name"] = selection.target
        if selection.digest is not None:
            body["expected_upstream_digest"] = selection.digest
    body["allowed_tools"] = [_allowed_rule_body(rule) for rule in allowed]
    policy = ProxyPolicySpec.model_validate(body)
    yaml_text = _render_yaml(
        policy, review, target=selection.target, digest=selection.digest, blockers=selection.blockers,
        max_review_entries=max_review_entries, events_read=state.events, skipped_lines=skipped_lines,
        non_observe_events=state.non_observe, ignored_events=selection.ignored,
    )
    return ProxyPolicyDraft(
        policy=policy,
        yaml_text=yaml_text,
        allowed_tools=tuple(rule.name for rule in allowed),
        review=tuple(review),
        events_read=state.events,
        skipped_lines=skipped_lines,
        non_observe_events=state.non_observe,
        ignored_events=selection.ignored,
    )


def _select(state: ObserveState, server: str | None) -> _Selection:
    """The upstream this draft is for, the per-tool totals attributed to it, events left out, and what
    keeps it from being pinned. The export unit is one self-reported name under one local configuration."""
    named = state.servers
    if not named:
        return _unpinned(
            state, "the log names no upstream server, so no tool can be attributed; export needs a named upstream",
        )
    if server is not None and server not in named:
        raise ValueError(f"The audit log names no upstream {server!r}; it names: {', '.join(sorted(named))}.")
    if server is None and len(named) != 1:
        listed = ", ".join(_json_quote(name) for name in sorted(named)[:20])
        return _unpinned(
            state, f"the log names more than one upstream ({listed}); export one upstream at a time with `server=`",
        )
    name = server if server is not None else next(iter(named))
    digests = named[name]
    if None in digests or len(digests) != 1:
        reason = (
            f"upstream {_json_quote(name)} has no valid recorded upstream_digest"
            " (legacy log, malformed digest, or unpinnable command configuration),"
            " so nothing can be attributed or pinned to it; review manually"
            if None in digests else
            f"upstream {_json_quote(name)} was observed under more than one local upstream configuration;"
            " export one local upstream at a time and review manually"
        )
        return _unpinned(state, reason, only=name)
    digest = next(iter(digests))
    unit, ignored, stray_poison = _unit(state, name, digest)
    blockers: tuple[str, ...] = (_UNATTRIBUTED_POISON,) if state.unattributed_poison or stray_poison else ()
    entries = [(name, tool, unit[tool]) for tool in sorted(unit)]
    if _REDACTED_MARK in name:
        return _Selection(
            None, digest, entries, ignored,
            ("the upstream name matched a sensitive rule and was redacted; confirm the upstream identity manually",
             *blockers),
        )
    return _Selection(name, digest, entries, ignored, blockers)


def _unpinned(state: ObserveState, reason: str, *, only: str | None = None) -> _Selection:
    """A draft that may not pin an upstream: every tool of `only` (or of the whole log) goes to review."""
    entries = [
        (event_server, name, seen)
        for (_digest, event_server, name), seen in sorted(state.tools.items(), key=entry_order)
        if only is None or event_server == only
    ]
    blockers = (reason, *([_UNATTRIBUTED_POISON] if state.unattributed_poison else []))
    ignored = 0 if only is None else sum(
        seen.events for (_digest, event_server, _name), seen in state.tools.items() if event_server != only
    )
    return _Selection(None, None, entries, ignored, blockers)


def _unit(state: ObserveState, name: str, digest: str) -> tuple[dict[str, ObservedTool], int, bool]:
    """The totals of the selected source, events left out, and whether an unattributable poisoning signal
    was seen. An unnamed event joins the source only when this name is the one user of `digest`."""
    merge_unnamed = all(other == name for other, digests in state.servers.items() if digest in digests)
    unit: dict[str, ObservedTool] = {}
    ignored = 0
    stray_poison = False
    for (event_digest, event_server, tool), seen in state.tools.items():
        merged = event_digest == digest and (event_server == name or (event_server is None and merge_unnamed))
        if merged:
            unit.setdefault(tool, ObservedTool()).absorb(seen)
        else:
            ignored += seen.events
            stray_poison = stray_poison or (event_server is None and bool(seen.poison))
    return unit, ignored, stray_poison


def _review_reasons(name: str, seen: ObservedTool, *, confirmed: bool) -> list[str]:
    """Why `name` is not allowlisted, in a fixed order; empty only when it is a confirmed clean candidate."""
    reasons: list[str] = []
    if _REDACTED_MARK in name:
        reasons.append("the name matched a sensitive rule and was redacted; review the raw identity")
    if seen.injected:
        reasons.append("a proxy-injected shadow tool, never a real upstream observation")
    if seen.ok == 0:
        reasons.append("no successful observe-mode call")
    if seen.unknown:
        reasons.append(f"{seen.unknown} call(s) did not record whether the upstream answered with an MCP error")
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
    if risky := _write_like_tokens(name):
        reasons.append("name looks write/execute-like (" + ", ".join(sorted(risky)) + ")")
    elif not _read_only_tokens(name):
        reasons.append("the name is not a known read-only operation")
    if not _SAFE_TOOL_NAME.match(name):
        reasons.append("unusual tool name")
    if not reasons and not confirmed:
        reasons.append("a read-only-looking candidate that no local confirmation names; confirm it explicitly")
    return reasons


def _words(name: str) -> list[str]:
    return re.split(r"[^A-Za-z0-9]+", _CAMEL_BOUNDARY.sub(" ", name).lower())


def _write_like_tokens(name: str) -> set[str]:
    """The risky words a tool name is built from, camelCase split included."""
    return {word for word in _words(name) if word in _RISKY_TOKENS}


def _read_only_tokens(name: str) -> set[str]:
    """The known read-only words a tool name is built from; an empty set fails the positive admission."""
    return {word for word in _words(name) if word in _READ_ONLY_TOKENS}


def _render_yaml(
    policy: ProxyPolicySpec,
    review: list[ToolReview],
    *,
    target: str | None,
    digest: str | None,
    blockers: tuple[str, ...],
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
        "# allowed_tools holds only tools a local confirmation named as read-only; every other tool, including",
        "# every clean candidate awaiting confirmation, is listed at the end for a human to decide on.",
        "# Upstream readOnlyHint annotations were recorded, never trusted.",
        f"# observe events read: {events_read}; non-observe events ignored: {non_observe_events};"
        f" malformed lines skipped: {skipped_lines}",
    ]
    if target is None:
        header.append(
            "# No tool is allowed and expected_server_name/expected_upstream_digest are not pinned: "
            + "; ".join(blockers)
        )
    else:
        header.append(f"# Pinned to local upstream configuration {_json_quote(digest or '')} (expected_upstream_digest)")
        header.append("# and self-reported expected_server_name; runtime audit_readonly fails closed on mismatch.")
        if ignored_events:
            header.append(f"# {ignored_events} event(s) of other upstreams were ignored for this draft.")
    text = "\n".join([*header, "", yaml.safe_dump(_policy_body(policy), sort_keys=False, allow_unicode=True)])
    if review:
        text = text.rstrip("\n") + "\n\n# Tools observed but left for human review:\n"
        for entry in review[:max_review_entries]:
            label = f"{entry.server}/{entry.tool}" if entry.server else entry.tool
            text += f"#   - {_json_quote(label)}: {'; '.join(entry.reasons)}\n"
        if len(review) > max_review_entries:
            text += f"#   ... and {len(review) - max_review_entries} more\n"
    return text


def _policy_body(policy: ProxyPolicySpec) -> dict[str, Any]:
    """The minimal policy mapping written to YAML, kept explicit so the file holds no default soup."""
    body: dict[str, Any] = {"mode": policy.mode}
    if policy.expected_server_name:
        body["expected_server_name"] = policy.expected_server_name
    if policy.expected_upstream_digest:
        body["expected_upstream_digest"] = policy.expected_upstream_digest
    body["allowed_tools"] = [_allowed_rule_body(rule) for rule in policy.allowed_tools]
    return body


def _allowed_rule_body(rule: AllowedToolRule) -> dict[str, Any]:
    """One allowlist rule as YAML holds it: the tool name, and the note a reviewer reads."""
    body: dict[str, Any] = {"name": rule.name}
    if rule.note:
        body["note"] = rule.note
    return body


def _json_quote(value: str) -> str:
    """A quoted, ASCII-only rendering, so upstream text can never rewrite a YAML comment."""
    return json.dumps(value, ensure_ascii=True)
