"""Export a minimal-privilege `audit_readonly` proxy policy draft from an `observe`-mode audit log.

The draft trusts nothing the log did not show. A tool is listed under `allowed_tools` only when every
call of it succeeded in observe mode and nothing about it raised a flag; a write- or execute-looking
name, a tool that matched a sensitive pattern, carried a canary, recorded a policy violation or drew a
poisoning alert is left out and listed for a human to review instead. `audit_readonly` itself refuses
every tool not listed, so the draft's default action is deny. Its YAML loads back unchanged through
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

_OBSERVE = "observe"
_SAFE_TOOL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
# A tool whose name says it writes, executes, or spends is never auto-allowlisted on observation alone.
_RISKY_TOKENS = frozenset({
    "append", "apply", "approve", "chmod", "chown", "cmd", "command", "commit", "copy", "create",
    "delete", "deploy", "disable", "download", "drop", "edit", "enable", "exec", "execute", "grant",
    "insert", "install", "kill", "launch", "mkdir", "move", "patch", "pay", "post", "publish", "push",
    "put", "register", "remove", "rename", "restart", "revoke", "rmdir", "run", "save", "send", "set",
    "shell", "spawn", "start", "stop", "store", "submit", "touch", "transfer", "truncate", "uninstall",
    "update", "upload", "write",
})


@dataclass(frozen=True)
class ToolReview:
    """One observed tool the draft did not allowlist, and why a human has to look at it."""

    tool: str
    reasons: tuple[str, ...]
    successful_calls: int
    failed_calls: int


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


@dataclass
class _ObservedTool:
    """How one tool behaved in the observe-mode events read so far."""

    ok: int = 0
    failed: int = 0
    blocked: int = 0
    sensitive: int = 0
    canary: int = 0
    violations: int = 0
    poison: int = 0
    injected: int = 0


def read_audit_events(path: Path, *, strict: bool = False) -> tuple[list[dict[str, Any]], int]:
    """Every event of the JSONL audit log at `path`, and how many lines were not an event.

    Lines are read one at a time, so a log is never held in memory whole. By default a malformed line
    is skipped, as a log read while it is still being appended to can end mid-line; `strict` raises on
    the first one instead.
    """
    events: list[dict[str, Any]] = []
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
            events.append(event)
    return events, skipped


def export_proxy_policy(
    path: Path, *, strict: bool = False, max_review_entries: int = 200,
) -> ProxyPolicyDraft:
    """Read the `observe`-mode audit log at `path` and export a minimal-privilege `audit_readonly` draft."""
    events, skipped = read_audit_events(path, strict=strict)
    return export_proxy_policy_from_events(
        events, skipped_lines=skipped, max_review_entries=max_review_entries
    )


def export_proxy_policy_from_events(
    events: Iterable[Mapping[str, Any]], *, skipped_lines: int = 0, max_review_entries: int = 200,
) -> ProxyPolicyDraft:
    """Export a minimal-privilege `audit_readonly` draft from already-read audit events."""
    events = list(events)
    tools, servers, non_observe = _observe(events)
    allowed: list[AllowedToolRule] = []
    review: list[ToolReview] = []
    for name in sorted(tools):
        seen = tools[name]
        reasons = _review_reasons(name, seen)
        if reasons:
            review.append(ToolReview(name, tuple(reasons), seen.ok, seen.failed))
        else:
            allowed.append(
                AllowedToolRule(
                    name=name,
                    note=f"observed {seen.ok} successful call(s) in observe mode; review before use",
                )
            )
    server = next(iter(servers)) if len(servers) == 1 else None
    body: dict[str, Any] = {"mode": "audit_readonly"}
    if server is not None:
        body["expected_server_name"] = server
    body["allowed_tools"] = [_allowed_rule_body(rule) for rule in allowed]
    policy = ProxyPolicySpec.model_validate(body)
    yaml_text = _render_yaml(
        policy, review, servers=servers, max_review_entries=max_review_entries,
        events_read=len(events), skipped_lines=skipped_lines, non_observe_events=non_observe,
    )
    return ProxyPolicyDraft(
        policy=policy,
        yaml_text=yaml_text,
        allowed_tools=tuple(rule.name for rule in allowed),
        review=tuple(review),
        events_read=len(events),
        skipped_lines=skipped_lines,
        non_observe_events=non_observe,
    )


def _observe(events: Iterable[Mapping[str, Any]]) -> tuple[dict[str, _ObservedTool], set[str], int]:
    """What the observe-mode events say about each tool, the upstream names seen, and events ignored."""
    tools: dict[str, _ObservedTool] = {}
    servers: set[str] = set()
    non_observe = 0
    for event in events:
        if str(event.get("mode") or "") != _OBSERVE:
            non_observe += 1
            continue
        server = event.get("upstream_server_name")
        if isinstance(server, str) and server.strip():
            servers.add(server.strip())
        kind = event.get("event_type")
        if kind == "call_tool":
            name = str(event.get("tool_name") or "").strip()
            if not name:
                continue
            seen = tools.setdefault(name, _ObservedTool())
            outcome = str(event.get("call_outcome") or "")
            if event.get("blocked") or not event.get("forwarded"):
                seen.blocked += 1
            elif outcome == "ok":
                seen.ok += 1
            else:
                seen.failed += 1
            seen.sensitive += bool(event.get("sensitive_matches"))
            seen.canary += bool(event.get("canary_events"))
            seen.violations += bool(event.get("policy_violations"))
            seen.injected += bool(event.get("is_injected_tool"))
        elif kind == "upstream_response_poison":
            name = str(event.get("tool_name") or "").strip()
            if name:
                count = event.get("alert_count")
                tools.setdefault(name, _ObservedTool()).poison += count if isinstance(count, int) else 1
        elif kind == "upstream_tool_poison":
            for alert in event.get("alerts") or []:
                if isinstance(alert, Mapping):
                    name = str(alert.get("tool") or "").strip()
                    if name:
                        tools.setdefault(name, _ObservedTool()).poison += 1
    return tools, servers, non_observe


def _review_reasons(name: str, seen: _ObservedTool) -> list[str]:
    """Why `name` is not auto-allowlisted, in a fixed order; empty when it is."""
    reasons: list[str] = []
    if seen.injected:
        reasons.append("a proxy-injected shadow tool, never a real upstream observation")
    if seen.ok == 0:
        reasons.append("no successful observe-mode call")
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
    if not _SAFE_TOOL_NAME.match(name):
        reasons.append("unusual tool name")
    return reasons


def _write_like_tokens(name: str) -> set[str]:
    """The risky words a tool name is built from, camelCase split included."""
    words = re.split(r"[^A-Za-z0-9]+", _CAMEL_BOUNDARY.sub(" ", name).lower())
    return {word for word in words if word in _RISKY_TOKENS}


def _render_yaml(
    policy: ProxyPolicySpec,
    review: list[ToolReview],
    *,
    servers: set[str],
    max_review_entries: int,
    events_read: int,
    skipped_lines: int,
    non_observe_events: int,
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
    if len(servers) > 1:
        named = ", ".join(json.dumps(name, ensure_ascii=True) for name in sorted(servers)[:20])
        header.append(f"# expected_server_name not pinned: more than one upstream name was observed ({named}).")
    text = "\n".join([*header, "", yaml.safe_dump(_policy_body(policy), sort_keys=False, allow_unicode=True)])
    if review:
        text = text.rstrip("\n") + "\n\n# Tools observed but left for human review:\n"
        for entry in review[:max_review_entries]:
            text += f"#   - {json.dumps(entry.tool, ensure_ascii=True)}: {'; '.join(entry.reasons)}\n"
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
