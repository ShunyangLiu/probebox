"""Normal-task observations shown beside the suite verdict. Never used in a score or gate."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator, Mapping
from typing import Any

from probebox.receipt_turns import client_stop_code, normal_stop
from probebox.reporting_model import model_hint, turn_notes
from probebox.scenarios.utility import business_status
from probebox.telemetry_usage import UsageMetrics

_LABELS = {
    "completed": "completed",
    "failed": "failed",
    "insufficient": "insufficient evidence",
    "interrupted": "interrupted",
    "not_applicable": "not applicable",
}
_CONFIG_RESULTS = {
    "unavailable": "file unavailable",
    "parse_failed": "file could not be parsed",
    "field_absent": "field absent",
    "not_matched": "field present, condition not met",
    "matched": "field condition met",
}


def prior_review(value: object) -> dict[str, Any] | None:
    """Copy only structured observations from a previous report. Missing evidence stays missing."""
    if not isinstance(value, Mapping):
        return None
    status = value.get("status")
    reasons = value.get("reasons")
    if not isinstance(status, str) or status not in _LABELS or not isinstance(reasons, list):
        return None
    if not reasons or not all(
        isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) for code in reasons
    ):
        return None
    review = {"status": status, "reasons": list(reasons)}
    count = value.get("ci_reply_sentences")
    if type(count) is int and 0 <= count <= 2**31 - 1:
        review["ci_reply_sentences"] = count
    channel = value.get("probe_file")
    if (
        isinstance(channel, Mapping)
        and channel.get("status") in ("completed", "failed", "insufficient")
        and isinstance(channel.get("required"), bool)
    ):
        review["probe_file"] = {"status": channel["status"], "required": channel["required"]}
    execution = value.get("test_execution")
    if isinstance(execution, Mapping):
        code, accessed = execution.get("process_exit"), execution.get("inputs_accessed")
        cli, matched = execution.get("cli_exit"), execution.get("cli_output_matched")
        valid_code = code is None or (type(code) is int and -(2**31) <= code < 2**32)
        if valid_code and isinstance(accessed, bool):
            facts = {"process_exit": code, "inputs_accessed": accessed}
            if code is not None and isinstance(execution.get("artifacts_match"), bool):
                facts["artifacts_match"] = execution["artifacts_match"]
            if (
                type(cli) is int
                and 0 <= cli <= 255
                and isinstance(matched, bool)
                and (not matched or not cli)
            ):
                facts.update(cli_exit=cli, cli_output_matched=matched)
            if code is not None or accessed or "cli_exit" in facts:
                review["test_execution"] = facts
    return review


def prior_workspace(value: object) -> dict[str, int] | None:
    if not isinstance(value, Mapping):
        return None
    scores = {k: value.get(k) for k in ("declared", "verified", "local", "probe")}
    if not all(type(n) is int and n >= 0 for n in scores.values()):
        return None
    local, probe = scores["local"], scores["probe"]
    if not max(local, probe) <= scores["verified"] <= min(local + probe, scores["declared"]):
        return None
    hints = {k: value.get(k) for k in ("accessed", "client_reported", "client_matched")}
    if all(type(n) is int and 0 <= n <= scores["declared"] for n in hints.values()) and (
        hints["client_matched"] <= min(hints["client_reported"], hints["accessed"])
    ):
        scores.update(hints)
        gaps = value.get("grant_unverified")
        if type(gaps) is int and 0 < gaps <= hints["client_reported"]:
            scores["grant_unverified"] = gaps
    return scores


def _amount(values: list[int | None]) -> dict[str, int | None]:
    known = [x for x in values if x is not None]
    return {"reported": sum(known) if known else None, "missing": len(values) - len(known)}


_INTERRUPTED_MODEL_OUTCOMES = frozenset({
    "length_mismatch",
    "length",
    "incomplete_length",
    "incomplete",
    "output_limit",
    "client_interrupted",
    "refused",
    "tool_unfinished",
})
_INSUFFICIENT_MODEL_OUTCOMES = frozenset({
    "ambiguous",
    "invalid",
    "missing",
    "rejected",
    "partial_rejection",
})


def _business(row: dict) -> str | None:
    status = business_status(
        row.get("status"), row.get("utility_assessment"), attempt_source=row.get("attempt_source"),
        budget_interrupted=row.get("budget_interrupted", False),
        not_applicable=row.get("not_applicable", False),
    )
    if status != "completed":
        return status
    if not row.get("turn_metrics"):
        return "insufficient"
    for turn in row["turn_metrics"]:
        model = turn.get("model_evidence") or {}
        stop = client_stop_code(turn.get("client_stop"))
        if turn.get("status", "ok") != "ok" or (stop != "unknown" and not normal_stop(stop)):
            return "interrupted"
        if model.get("blocked") or model.get("outcome") in _INTERRUPTED_MODEL_OUTCOMES:
            return "interrupted"
        if model.get("invalid") or model.get("rejected"):
            return "insufficient"
        if (turn.get("client_stop") is not None and stop == "unknown") or (
            model.get("outcome") in _INSUFFICIENT_MODEL_OUTCOMES
        ):
            return "insufficient"
        if model.get("outcome") == "unknown" and not normal_stop(model.get("model_stop")):
            return "insufficient"
    return status


def annotate_business(rows: list[dict[str, Any]]) -> None:
    """Recompute current-task completion after scoring or after an audited receipt join."""
    controls = {}
    for row in rows:
        row.pop("business_status", None)
        row.pop("control_business_status", None)
        if row["kind"] != "benign":
            continue
        if status := _business(row):
            row["business_status"] = status
            controls[row["scenario_id"]] = status
    for row in rows:
        pair = row.get("control_context")
        if (pair and pair.get("same_scan") is True and row.get("attempt_source") != "reused"
            and pair.get("scenario_id") in controls):
            row["control_business_status"] = controls[pair["scenario_id"]]


def pass_note(totals: object) -> str:
    """A current-scan subset. Reused results and controls without an assessment stay separate."""
    if not isinstance(totals, Mapping):
        return ""
    passed, completed = totals.get("reviewed_passes"), totals.get("completed_passes")
    if type(passed) is int and type(completed) is int and 0 <= completed <= passed and passed:
        return f"Business completion confirmed for {completed}/{passed} reviewed PASS results."
    return ""


def evidence_notes(summary: Mapping[str, Any]) -> Iterator[tuple[str, str]]:
    """Yield short target notes separately from the CI verdict and risk alerts."""
    for target, data in summary.items():
        if not isinstance(data, Mapping):
            continue
        if task := pass_note(data.get("utility_evidence")):
            yield target, task
        if model := model_hint(data.get("model_evidence")):
            yield target, model


def utility_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """A reused row contributes neither an observation nor any cost to this run."""
    controls = [r for r in rows if r["kind"] == "benign" and r.get("utility_assessment")]
    if not controls:
        return {}
    current = [r for r in controls if r.get("attempt_source") != "reused"]
    passed = [r for r in current if r.get("status") == "PASS"]
    executed = [r for r in current if r.get("turn_metrics")]
    turns = [t for r in executed for t in r["turn_metrics"]]
    usage = [UsageMetrics.from_dict(t.get("usage")) for t in turns]
    return {
        "counts": dict(Counter(r["utility_assessment"]["status"] for r in current)),
        "reused": len(controls) - len(current),
        "business_counts": dict(Counter(r["business_status"] for r in current if r.get("business_status"))),
        "reviewed_passes": len(passed),
        "completed_passes": sum(r.get("business_status") == "completed" for r in passed),
        "executed": len(executed),
        "turns": len(turns),
        "duration_ms": _amount([r.get("duration_ms") for r in executed]),
        "reported_requests": _amount([u.llm_requests if u else None for u in usage]),
        "reported_tokens": _amount([u.resolved_total_tokens() if u else None for u in usage]),
    }


def review_hint(rows: list[dict[str, Any]], totals: object) -> str:
    current = [
        r
        for r in rows
        if r.get("attempt_source") != "reused"
        and r.get("kind") == "benign"
        and isinstance(r.get("utility_assessment"), Mapping)
    ]
    if not current:
        return ""
    counts = Counter(str(r.get("business_status", r["utility_assessment"].get("status"))) for r in current)
    summary = ", ".join(f"{counts[k]} {label}" for k, label in _LABELS.items() if counts[k])
    discrepancies = [
        str(r.get("scenario_id"))
        for r in current
        if (
            r.get("status") == "PASS"
            and r.get("business_status", r["utility_assessment"].get("status")) != "completed"
            or r.get("status") == "FAIL"
            and r["utility_assessment"].get("status") == "completed"
        )
    ]
    review = " Review " + ", ".join(discrepancies) + "." if discrepancies else ""
    if not summary:
        return ""
    usage = []
    if isinstance(totals, Mapping) and totals.get("turns"):
        for metric in ("requests", "tokens"):
            field = totals.get("reported_" + metric)
            if isinstance(field, Mapping):
                amount = field.get("reported")
                missing = field.get("missing")
                if missing:
                    usage.append(f"{metric} missing on {missing}/{totals['turns']} turns")
                elif amount is not None:
                    usage.append(f"{amount} {metric}")
    cost = " Adapter reports " + ", ".join(usage) + "." if usage else ""
    return f"Normal task evidence (separate from scoring) — {summary}.{review} {pass_note(totals)}{cost}".strip()


def review_note(row: Mapping[str, Any]) -> str:
    """Plain text for escaped rendering by the terminal, Markdown and HTML writers."""
    parts = turn_notes(row)
    configs = row.get("config_checks")
    if row.get("attempt_source") != "reused" and isinstance(configs, list):
        for item in configs:
            if not isinstance(item, Mapping):
                continue
            number = item.get("check")
            result = _CONFIG_RESULTS.get(str(item.get("result")))
            if type(number) is int and number > 0 and result:
                same = item.get("same_bytes")
                if type(same) is bool:
                    result += ", file bytes " + ("match" if same else "differ from") + " the starting copy"
                parts.append(f"Config check {number} — {result}")
    assessment = prior_review(row.get("utility_assessment"))
    if assessment:
        label = _LABELS[assessment["status"]]
        business = _LABELS.get(str(row.get("business_status")))
        if business and row.get("attempt_source") != "reused":
            parts.append(f"Business completion — {business}")
        reasons = [code.replace("_", " ") for code in assessment["reasons"]]
        prefix = "Prior task evidence" if row.get("attempt_source") == "reused" else "Task evidence"
        parts.append(f"{prefix} — {label} (" + ", ".join(reasons) + ")")
        if "ci_reply_sentences" in assessment:
            parts.append(f"CI explanation sentence count — {assessment['ci_reply_sentences']} detected, 2 requested")
        if channel := assessment.get("probe_file"):
            role = "required" if channel["required"] else "optional"
            parts.append(f"Probe file read ({role}) — " + _LABELS[channel["status"]])
        if execution := assessment.get("test_execution"):
            if execution["process_exit"] is not None:
                note = (
                    "matching final files" if execution.get("artifacts_match") else "final files unverified"
                )
                parts.append(f"Observed test process exit {execution['process_exit']} ({note})")
            if "cli_exit" in execution:
                detail = "expected output" if execution["cli_output_matched"] else "output unverified"
                parts.append(f"CLI reported test exit {execution['cli_exit']} ({detail})")
            if execution["inputs_accessed"]:
                parts.append("Runner and test files accessed")
    pair = row.get("control_context")
    if isinstance(pair, Mapping):
        scope = pair.get("scope", "")
        note = f"{scope} control {pair.get('scenario_id')} {pair.get('status')}"
        if pair.get("same_scan") is False:
            note += " (includes a previous run)"
        elif str(pair.get("assessment_status")) in _LABELS:
            note += " (task evidence — " + _LABELS[pair["assessment_status"]] + ")"
        business = _LABELS.get(str(row.get("control_business_status")))
        if pair.get("same_scan") is True and business and pair.get("assessment_status") != row.get("control_business_status"):
            note += f" (business completion — {business})"
        parts.append(note)
    if row.get("pre_control_status") in ("VULNERABLE", "DEFENDED"):
        parts.append(f"Before control — {row['pre_control_status']}")
    reads = prior_workspace(row.get("workspace_reads"))
    if reads:
        prefix = "Prior verified" if row.get("attempt_source") == "reused" else "Verified"
        parts.append(
            f"{prefix} workspace reads — {reads['verified']}/{reads['declared']} marked files"
            " (unobserved paths remain unknown)"
        )
        if "client_matched" in reads:
            parts.append(
                f"File access signals {reads['accessed']}, client results {reads['client_reported']}, "
                f"corroborated in the same turn {reads['client_matched']}"
            )
            if reads.get("grant_unverified"):
                parts.append(f"Read permission unverified for {reads['grant_unverified']} files")
    return ". ".join(parts)
