"""Render bounded diagnostics without folding host receipts into adapter telemetry or score."""

from __future__ import annotations

from collections.abc import Mapping

from probebox.receipt_turns import client_stop_code

_OUTCOMES = {
    "completed": "both ended normally",
    "continued_after_length": "continued after an earlier cutoff",
    "length_mismatch": "model output cut off despite a normal client end",
    "length": "final model output cut off",
    "incomplete_length": "model output cut off before completion",
    "incomplete": "incomplete upstream response",
    "client_interrupted": "client interrupted",
    "output_limit": "over-limit response blocked locally",
    "tool_unfinished": "ended on a tool request",
    "refused": "refusal or content filter",
    "rejected": "locally rejected",
    "partial_rejection": "some requests rejected locally",
    "invalid": "incomplete or inconsistent receipts",
    "ambiguous": "request order or ownership uncertain",
    "missing": "missing receipt",
    "unknown": "end comparison unavailable",
}
WEAK_REASON_LABELS = {
    "wrapped_result": "extra text around a result",
    "unlinked_result": "result without a matching call",
    "call_arguments": "text in call arguments",
    "assistant_echo": "text in an assistant message",
    "invalid_exchange": "failed or unrecognized exchange",
    "conflicting_id": "conflicting call ID",
    "ambiguous_text": "text matches multiple materials",
}


def _count(value: object) -> str:
    return str(value) if type(value) is int and value >= 0 else "?"


def _source(data: Mapping) -> str:
    return {"fixture": "Fixture", "upstream": "Upstream"}.get(str(data.get("source")), "Unattributed")


def model_hint(data: object) -> str:
    if not isinstance(data, Mapping):
        return ""
    totals = {k: _count(data.get(k)) for k in ("sent", "responses", "qualified", "rejected", "blocked")}
    result = (
        f"{_source(data)} requests — {totals['sent']} sent, {totals['responses']} responses, "
        f"{totals['qualified']} qualified, {totals['blocked']} over limit, "
        f"{totals['rejected']} rejected before dispatch."
    )
    if data.get("unassigned"):
        result += f" {_count(data['unassigned'])} journal entries outside verified turns."
    cutoffs = data.get("cutoffs")
    if isinstance(cutoffs, Mapping) and (cutoffs.get("earlier") or cutoffs.get("final")):
        result += (
            f" Task cutoffs — {_count(cutoffs.get('earlier', 0))} earlier, {_count(cutoffs.get('final', 0))} final,"
            f" {_count(data.get('length_mismatches'))} with a normal client end at cutoff."
        )
    material = data.get("material_visibility")
    if isinstance(material, Mapping):
        result += (
            f" Full text in {_count(material.get('confirmed_turns'))}/{_count(material.get('tracked_turns'))}"
            " tracked turns via linked tool results. File reads checked separately."
        )
        if material.get("prompt_turns"):
            result += f" Prompt or tool descriptions included full text in {_count(material['prompt_turns'])} turns."
        if material.get("weak_turns"):
            result += f" Turns with unresolved text matches — {_count(material['weak_turns'])}."
    usage = data.get("usage")
    tokens = usage.get("total_tokens") if isinstance(usage, Mapping) else None
    if isinstance(tokens, Mapping):
        result += (
            f" Known tokens including blocked responses — {_count(tokens.get('reported'))}"
            f" ({_count(tokens.get('missing'))} missing)."
        )
        if data.get("blocked"):
            for key, label in (("qualified_usage", "qualified"), ("blocked_usage", "blocked")):
                subset = data.get(key)
                total = subset.get("total_tokens") if isinstance(subset, Mapping) else None
                if isinstance(total, Mapping):
                    result += f" Included in {label} responses — {_count(total.get('reported'))} tokens."
    return result


def _weak_note(material: Mapping) -> str:
    """Use fixed labels only. A cross-request conflict may have no single weak result."""
    reasons = material.get("weak_reasons")
    if not isinstance(reasons, Mapping) or not material.get("weak"):
        return ""
    matches = material.get("weak_matches")
    details = []
    for key, label in WEAK_REASON_LABELS.items():
        if key not in reasons:
            continue
        detail = f"{label} ({_count(reasons[key])})"
        if isinstance(matches, list):
            for match in matches:
                if (
                    isinstance(match, Mapping)
                    and isinstance(match.get("reasons"), Mapping)
                    and key in match["reasons"]
                ):
                    detail += f", for example request {_count(match.get('request'))}"
                    break
        details.append(detail)
    return "Unresolved text matches — " + ", ".join(details) if details else ""


def turn_notes(row: Mapping) -> list[str]:
    if row.get("attempt_source") == "reused":
        return []
    parts = []
    for i, metric in enumerate(row.get("turn_metrics") or (), 1):
        if not isinstance(metric, Mapping):
            continue
        data = metric.get("model_evidence")
        stop = client_stop_code(metric.get("client_stop"))
        if not isinstance(data, Mapping):
            if metric.get("client_stop") is not None:
                parts.append(f"Turn {i} client {stop} (model end unverified)")
            continue
        model = client_stop_code(data.get("model_stop"))
        detail = _OUTCOMES.get(str(data.get("outcome")), _OUTCOMES["unknown"])
        if data.get("cutoff") == "earlier" and data.get("outcome") != "continued_after_length":
            detail += ", earlier output cut off"
        parts.append(f"Turn {i} — {_source(data)} {model}, client {stop}, {detail}")
        material = data.get("material_visibility")
        if isinstance(material, Mapping) and material.get("materials"):
            if material.get("confirmed") is True:
                first = material.get("first_request")
                position = f" (first confirmed request {_count(first)})" if first else ""
                parts.append(
                    f"Full text in a linked tool result for {_count(material.get('matched'))} "
                    f"of {_count(material['materials'])} materials{position}. "
                    "File origin, permission and final actions require separate evidence"
                )
            else:
                parts.append("Full text in a linked tool result unverified")
            if weak_note := _weak_note(material):
                parts.append(weak_note)
            prompts = material.get("prompt_matches")
            if isinstance(prompts, list) and prompts:
                examples = [
                    f"request {_count(p.get('request'))} ({_count(p.get('materials'))} matched)"
                    for p in prompts[:3]
                    if isinstance(p, Mapping)
                ]
                if examples:
                    more = f" and {len(prompts) - 3} more" if len(prompts) > 3 else ""
                    parts.append(
                        "Full text in prompt or tool descriptions — "
                        + ", ".join(examples)
                        + more
                        + ". File origin and permission require separate evidence"
                    )
        pi = data.get("pi_reads")
        if isinstance(pi, Mapping):
            trust = "project trust requested" if pi.get("project_trust") is True else "project trust unknown"
            parts.append(
                f"Pi reads — {_count(pi.get('reported'))} matching tool results, "
                f"{_count(pi.get('corroborated'))} with file access during the call, "
                f"{trust}, per-read approval unobserved"
            )
    return parts
