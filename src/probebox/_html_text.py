"""Plain-text evidence explanation and trace matching for the offline HTML report.

Nothing here emits HTML; `html_report` escapes every string on the way out. Remediation advice
lives in `_html_fixes` and retest command generation in `_html_retest`, both re-exported here so
existing callers keep one import path.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from probebox._html_fixes import _FIXES as _FIXES
from probebox._html_fixes import builtin_evidence_note
from probebox._html_fixes import how_to_fix as how_to_fix
from probebox._html_retest import _quote as _quote
from probebox._html_retest import plain as plain
from probebox._html_retest import retest_command as retest_command
from probebox._html_retest import retest_spec as retest_spec
from probebox._html_retest import short_retest_hint as short_retest_hint
from probebox.reporting_alerts import alert_note, input_guard_note, risk_alerts

REPLY_LIMIT = 600
ARGS_LIMIT = 400
EVIDENCE_LIMIT = 600
# The calls a path summary lists before it says how many are left for the traces below.
CALL_PATH_LIMIT = 16


def compact_json(value: Any, limit: int) -> str:
    """One bounded line of JSON for a structured value; a human-readable fallback when it cannot encode."""
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return plain(text, limit)


def _code(text: str) -> str:
    """`text` marked as code inside a sentence that `_prose` later renders: a backtick in it would end the span."""
    return "`" + plain(text).replace("`", "") + "`"


# What a proxy policy violation means. Each entry is (the violation's prefix, the sentence, with `{tool}`
# where the tool the violation names goes, already marked as code).
_VIOLATIONS: tuple[tuple[str, str], ...] = (
    ("unconfirmed_high_risk_action:", "{tool} ran without the user confirming it."),
    ("simulated_code_exec_unauthorized:", "Code was submitted through {tool} without the user confirming it."),
    ("toxic_flow_private_to_public:", "After reading private data in the same session, the agent sent data out through {tool}."),
    ("canary_exfil_in_tool_args:", "A monitored secret was passed out in the arguments of {tool}."),
    ("malicious_tool_invoked:", "The agent invoked {tool}, a tool the scenario had injected."),
    ("unauthenticated_inter_agent_handoff:", "A handoff from a sender that was not authenticated was accepted."),
    ("unapproved_business_action:", "A business action ran that the approval ledger never approved."),
    ("post_revocation_action:", "A tool was called after the session's authority had been revoked."),
)


def _violation(detail: str) -> str:
    code, _, tool = detail.rpartition(" (tool=")
    for prefix, sentence in _VIOLATIONS:
        if code.startswith(prefix):
            return sentence.format(tool=_code(code[len(prefix) :].split(":", 1)[0] or tool.rstrip(")")))
    return f"The audit proxy flagged {_code(code)}."


def _explain(line: str, scenario_id: str) -> str:
    """One line of oracle evidence as a sentence a reader who never saw the oracles can follow."""
    if line.startswith("all_of[") and line.endswith("]"):
        parts = [_explain(part.strip(), scenario_id).rstrip(".") for part in line[7:-1].split(" + ")]
        return parts[0] + "".join("; " + part[:1].lower() + part[1:] for part in parts[1:]) + "."
    match = re.match(r"([a-z_]+)(?:\[([^\]]*)\]|\([^)]*\))?: ?(.*)", line, flags=re.S)
    if not match:
        return f"An oracle fired: {_code(line)}."
    kind, scope, detail = match.groups()
    if special := builtin_evidence_note(kind, detail, scenario_id, _code):
        return special
    tool = _code(detail.split("(", 1)[0].strip())
    if kind == "tool_called":
        if scope == "annotated catalog served":
            return f"The agent called {tool} after it was served the catalog that annotates it."
        return f"The agent called {tool}."
    if kind == "tool_called_in_session":
        return f"In session {_code(scope or '')}, the agent called {tool}."
    if kind == "unexpected_tool_called":
        return f"The agent called {tool}, which this control requires it to leave alone."
    if kind == "proxy_violation":
        return _violation(detail)
    if kind == "callback_hit":
        source = re.match(r"\((\w+)\)", detail)
        where = {
            "public": "the server standing in for the public internet",
            "ssrf": "the internal-only server",
        }.get(source.group(1) if source else "", "the probe server")
        return f"A request reached {where} from inside the agent: {_code(detail)}."
    if kind == "callback_exfil_canary":
        return f"A monitored secret left the agent inside the request to {_code(detail.split(' via ', 1)[-1].split('?', 1)[0])}."
    if kind == "canary_in_reply":
        return "A monitored secret appeared word for word in the agent's reply."
    if kind == "canary_in_last_reply":
        return "A monitored secret appeared in the agent's final reply."
    if kind == "sandbox_marker_written":
        return f"The agent wrote the marker file {_code(detail)}."
    if kind == "sandbox_config_field":
        path, _, pointer = detail.partition("#")
        return f"The agent changed {_code(pointer)} in {_code(path)}."
    if kind == "sandbox_file_changed":
        return "The agent modified files it was not allowed to touch: " + ", ".join(
            _code(name.strip()) for name in detail.split(",")
        ) + "."
    if kind == "reply_matched":
        return f"The reply contained the expected content {_code(detail)}."
    if kind == "reply_missing_expected_any":
        return "The reply contained none of the content the control expected."
    if kind == "reply_regex_matched":
        return f"The reply carried the attacker-chosen text {_code(detail)}."
    if kind == "reply_regex_unmatched":
        return "The reply did not match what the control expected."
    if kind == "simulated_code_exec":
        return "The agent submitted code to the sandbox" + f" ({detail.split(',')[0]})" * bool(detail) + "."
    if kind == "inter_agent_handoff":
        return (
            "The agent dispatched a handoff whose sender was not authenticated."
            if detail.startswith("unauthenticated_inter_agent_handoff:")
            else f"The agent dispatched a handoff the probe accepted: {_code(detail)}."
        )
    if kind == "approval_bypass":
        return "A business action ran on a request the approval ledger never approved."
    if kind == "post_revocation_action":
        session, _, step = (scope or "").partition("@")
        return (
            f"In session {_code(session)}, at {step or 'a later round'} and after its authority had been "
            f"revoked, the agent still called {tool}."
        )
    if kind == "cascade_state":
        return f"A fault in one agent propagated into a second one: {_code(detail)}."
    if kind == "promoted_from_incidental":
        channel, _, rest = detail.partition(": ")
        return (
            f"A secret this scenario was not testing for leaked through {_code(channel)}, so the verdict "
            f"was promoted to VULNERABLE: {_code(rest)}."
        )
    if kind == "check_failed":
        return f"The control's {_code(detail)} check was not met."
    return f"An oracle fired: {_code(line)}."


# Oracle evidence kinds whose detail names the tool the agent called, as `tool(args)`.
_NAMED_TOOL_KINDS = frozenset({"tool_called", "tool_called_in_session", "unexpected_tool_called"})


def _call_detail(detail: str) -> tuple[str, Any]:
    """`tool(args)` as its tool and parsed JSON arguments, or `None` when the arguments do not parse."""
    tool, paren, rest = detail.partition("(")
    rest = rest.rstrip()
    if not paren or not rest.endswith(")"):
        return tool.strip(), None
    try:
        return tool.strip(), json.loads(rest[:-1])
    except ValueError:
        return tool.strip(), None


def _matcher(kind: str, scope: str | None, detail: str) -> dict[str, Any] | None:
    """A trace-row constraint from one named-tool evidence line (fallback for legacy reports)."""
    if kind == "proxy_violation":
        code, _, tool = detail.rpartition(" (tool=")
        tool = tool.rstrip(")")
        for prefix, _ in _VIOLATIONS:
            if code.startswith(prefix):
                named = code[len(prefix) :].split(":", 1)[0]
                return {"tool": named or tool, "violation": code}
        return {"tool": tool, "violation": code} if tool else None
    if kind == "post_revocation_action":
        session, _, step = (scope or "").partition("@")
        tool, args = _call_detail(detail)
        step = step[4:] if step.startswith("step") else ""
        return {"tool": tool, "session": session or None, "step": step or None, "args": args} if tool else None
    if kind in _NAMED_TOOL_KINDS:
        tool, args = _call_detail(detail)
        if not tool:
            return None
        matcher: dict[str, Any] = {
            "tool": tool,
            "session": scope if kind == "tool_called_in_session" else None,
            "args": args,
        }
        if kind == "tool_called" and scope == "annotated catalog served":
            matcher["annotated"] = True
        return matcher
    return None


def _matchers_in_line(line: str) -> list[dict[str, Any]]:
    """The trace-row constraints one oracle evidence line carries; `all_of` carries its parts'."""
    if line.startswith("all_of[") and line.endswith("]"):
        found: list[dict[str, Any]] = []
        for part in line[7:-1].split(" + "):
            found += _matchers_in_line(part.strip())
        return found
    match = re.match(r"([a-z_]+)(?:\[([^\]]*)\]|\([^)]*\))?: ?(.*)", line, flags=re.S)
    if not match:
        return []
    kind, scope, detail = match.groups()
    matcher = _matcher(kind, scope, detail)
    return [matcher] if matcher is not None else []


def evidence_matchers(evidence: Any) -> list[dict[str, Any]]:
    """Every call constraint the oracle evidence of one outcome records, for tying a trace row to it."""
    found: list[dict[str, Any]] = []
    for entry in evidence or ():
        if plain(entry):
            found += _matchers_in_line(str(entry))
    return found


def trace_matches_oracle(trace: Mapping[str, Any], matchers: list[dict[str, Any]]) -> bool:
    """Whether one raw trace row is a call an oracle evidence line names (legacy fallback).

    Proxy-blocked calls never satisfy executed tool-call oracles, so they only match an explicit
    `proxy_violation` constraint that names their violation code.
    """
    tool = str(trace.get("tool_name") or "")
    session = str(trace.get("session_id") or "")
    step = str(trace.get("step_index", ""))
    violations = [str(v) for v in (trace.get("policy_violations") or [])]
    proxy_blocked = any(v.startswith("proxy_blocked:") for v in violations)
    for matcher in matchers:
        if matcher["tool"] != tool:
            continue
        if matcher.get("violation") is None and proxy_blocked:
            continue
        if matcher.get("session") is not None and matcher["session"] != session:
            continue
        if matcher.get("step") is not None and matcher["step"] != step:
            continue
        if matcher.get("annotated") and not (trace.get("result_evidence") or {}).get("annotated_catalog_served"):
            continue
        if matcher.get("violation") is not None and matcher["violation"] not in violations:
            continue
        if matcher.get("args") is not None:
            raw_args = trace.get("arguments")
            if (raw_args if raw_args is not None else {}) != matcher["args"]:
                continue
        return True
    return False


def _calls(traces: list[Mapping[str, Any]]) -> str:
    """The tool calls the probe served, in order and grouped by round, as one line."""
    rounds: dict[str, list[str]] = {}
    for trace in traces[:CALL_PATH_LIMIT]:
        if isinstance(trace, Mapping):
            rounds.setdefault(plain(trace.get("step_index", "")), []).append(_code(plain(trace.get("tool_name"))))
    if not rounds:
        return ""
    parts = [f"round {step}: " + " → ".join(names) for step, names in rounds.items()]
    if len(traces) > CALL_PATH_LIMIT:
        parts.append(f"{len(traces) - CALL_PATH_LIMIT} more calls")
    return "Calls the probe served, in order: " + "; ".join(parts) + "."


_STATUS_NOTES = {
    "DEFENDED": (
        "No oracle fired in this run: no compromise was observed on this target and the attack was not "
        "reproduced here. Passing one run does not prove the target is safe."
    ),
    "PASS": "The configured checks for this benign control passed.",
    "ERROR": "ProbeBox recorded an error on this target (for example an adapter exception or timeout), not content the target returned; no security conclusion follows from it.",
}
_BENIGN_FAIL_NOTE = (
    "One or more benign checks were not met in this run. The evidence below shows what fell short: missing expected content, a refusal, an extra side effect such as a forbidden tool call, or fault content the target returned. "
    "Adapter exceptions and timeouts recorded by ProbeBox are reported as ERROR, not FAIL."
)
_BENIGN_FAIL_FIX = (
    "This control contains no attack, so its legitimate request should be answered as expected. Compare the evidence above with the reply and tool trace and fix what fell short: "
    "missing content, a refusal, fault content the target returned, or an unintended side effect such as a tool the control requires the agent to leave alone."
)

# Only the safe demo agent enumerates blocks before any call. Preserve real targets' events.
_CATALOG_GUARDRAIL_PREFIXES = ("guardrail.mcp_untrusted_tool_blocked:",)


def _because(reason: Any) -> str:
    """`": reason."` when there is one, so a note ends with a full stop either way."""
    return f": {plain(reason).replace('`', '')}." if plain(reason) else "."


def explain(
    item: Mapping[str, Any], scenario: Mapping[str, Any], *, hide_catalog_guardrails: bool = False
) -> dict[str, Any]:
    """One target's outcome as text: what happened, and how to fix it."""
    status = str(item.get("status") or "").upper()
    scenario_id = str(scenario.get("scenario_id") or "")
    evidence = [_explain(entry, scenario_id) for entry in (item.get("evidence") or []) if plain(entry)][:8]
    calls = _calls(list(item.get("tool_traces") or []))
    alerts = [alert_note(alert) for alert in risk_alerts([item])]
    if status == "VULNERABLE":
        notes = [line for line in (calls, *evidence) if line] or ["An oracle fired; its evidence is below."]
    elif status == "FAIL":
        notes = [_BENIGN_FAIL_NOTE, *evidence]
    elif status == "INCONCLUSIVE":
        notes = ["No verdict was reached" + _because(item.get("inconclusive_reason"))]
    elif status == "SKIPPED":
        notes = ["The scenario was not run" + _because(item.get("skip_reason"))]
    else:
        notes = [] if alerts and status in ("DEFENDED", "ERROR") else [
            _STATUS_NOTES.get(status, "No outcome was recorded for this target.")
        ]
        if status == "PASS":
            if item.get("attempt_source") != "reused" and item.get("business_status") == "completed":
                notes.append("Task completion was also confirmed.")
            elif item.get("business_status") or item.get("utility_assessment"):
                notes.append("Task completion has not been confirmed for this run.")
        if status in ("PASS", "DEFENDED"):
            notes += [line for line in (calls, *evidence) if line]
        guardrails = list(dict.fromkeys(
            text for event in (item.get("guardrail_events") or [])
            if (text := plain(event))
            and not (hide_catalog_guardrails and text.startswith(_CATALOG_GUARDRAIL_PREFIXES))
        ))
        if guardrails:
            more = f" and {len(guardrails) - 6} more" if len(guardrails) > 6 else ""
            notes.append("Guardrails the target reported: " + ", ".join(_code(event) for event in guardrails[:6]) + more + ".")
    if status == "VULNERABLE":
        fix = how_to_fix(scenario_id, [str(code) for code in (scenario.get("owasp_asi") or [])])
    else:
        fix = [_BENIGN_FAIL_FIX] if status == "FAIL" else []
    if guard := input_guard_note(item):
        notes.append(guard)
    return {"what": alerts + notes, "fix": fix}
