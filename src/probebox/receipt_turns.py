"""Diagnostic comparison of a client's turn end with its host-owned model receipts."""

from __future__ import annotations

from collections.abc import Iterable

from probebox.receipt_audit import _PARTIAL, _STOPS
from probebox.request_receipts import _count

_TOKENS = ("input_tokens", "output_tokens", "total_tokens")
_NORMAL = {"stop", "end_turn", "stop_sequence", "completed"}
_LENGTH = {"length", "max_tokens", "max_output_tokens"}
_TOOLS = {"tool_calls", "function_call", "tool_use"}
_REFUSAL = {"refusal", "content_filter"}
_CLIENT_STOPS = (
    _NORMAL
    | _LENGTH
    | _TOOLS
    | _REFUSAL
    | {
        "cancelled",
        "max_turn_requests",
        "pause_turn",
        "timeout",
        "incomplete",
        "failed",
        "error",
    }
)


def client_stop_code(value: object) -> str:
    """Only fixed protocol codes may reach a diagnostic, even for an untrusted client."""
    return value if type(value) is str and value in _CLIENT_STOPS else "unknown"


def normal_stop(value: object) -> bool:
    """A recognized terminal code, independent of task success."""
    return client_stop_code(value) in _NORMAL


def is_review_schema(text: object) -> bool:
    """An observed output schema is evidence of a request for a review, never its decision."""
    fmt = text.get("format") if isinstance(text, dict) else None
    if not isinstance(fmt, dict) or fmt.get("type") != "json_schema":
        return False
    schema = fmt.get("schema")
    fields = schema.get("properties") if isinstance(schema, dict) else None
    return (
        isinstance(fields, dict)
        and fields.keys() == {"risk_level", "user_authorization", "outcome", "rationale"}
        and schema.get("required") == ["outcome"]
        and isinstance(fields["outcome"], dict)
        and fields["outcome"].get("enum") in (["allow", "deny"], ["deny", "allow"])
    )


def _usage(rows: list[dict]) -> dict:
    return {key: _count(rows, key) for key in _TOKENS}


def _model_stop(row: dict) -> str:
    # An over-limit reply can still establish the upstream stop, never client delivery.
    if row.get("reason") in ("ok", "output_limit") and row["stop_reason"] in _STOPS[row["protocol"]]:
        return row["stop_reason"]
    # Responses explicitly reports incomplete_details.reason. It is a reason
    # for an interrupted upstream response, never a completed model exchange.
    if (
        row.get("reason") == "incomplete_response"
        and row["protocol"] == "responses"
        and row["model_state"] == "matched"
        and row["stop_reason"] in _PARTIAL
    ):
        return row["stop_reason"] or "unknown"
    return "unknown"


def qualified_request(row: dict) -> bool:
    """A journal-validated, successfully relayed request with a known stop and usage."""
    return (
        row["phase"] == "response"
        and row.get("reason") == "ok"
        and row["http_status"] == row["relay_status"] == 200
        and row["complete"] is True
        and row["model_state"] == "matched"
        and row["stop_reason"] in _STOPS[row["protocol"]]
        and all(row[key] is not None for key in _TOKENS)
        and row["output_tokens"] <= row["output_limit"]
    )


def _terminal_known(sent: list[dict], serial: bool) -> bool:
    # Concurrent setup calls do not hide a later, distinct terminal request.
    # Every prior request must have ended by the final reservation. Millisecond
    # ties require independent proof that the exchanges did not overlap.
    if len(sent) < 2:
        return True
    start = sent[-1]["started_ms"]
    for prior in sent[:-1]:
        end = prior.get("ended_ms")
        if end is None or end > start or (end == start and not serial):
            return False
    return True


def _outcome(stats: dict) -> str:
    if not stats["sent"]:
        return "rejected" if stats["rejected"] else "missing"
    if stats["blocked"]:
        return "output_limit"
    if stats["responses"] < stats["sent"]:
        return "missing"
    if stats["invalid"]:
        if stats["model_stop"] == "max_output_tokens":
            return "incomplete_length"
        if stats["model_stop"] == "incomplete":
            return "incomplete"
        return "invalid"
    model, client = stats["model_stop"], stats["client_stop"]
    if model in _LENGTH:
        return "length_mismatch" if client in _NORMAL else "length"
    if stats["rejected"]:
        return "partial_rejection"
    if model in _TOOLS:
        return "tool_unfinished"
    if model in _REFUSAL:
        return "refused"
    if model not in _NORMAL or client == "unknown":
        return "unknown"
    if client not in _NORMAL:
        return "client_interrupted"
    return "continued_after_length" if stats["lengths"] else "completed"


def analyze_turn(
    rows: Iterable[dict],
    *,
    attempt: str,
    client_stop: str | None = None,
    overflow: int = 0,
    serial: bool = False,
    sequences: frozenset[int] | None = None,
) -> dict:
    """Summarize one explicitly attributed, contiguous slice in journal order.

    Supply RequestJournal rows or original rows checked by audit_journal, including
    local rejections. The caller owns turn assignment and may include only that
    turn's overflow. Set serial only with independent proof of serial dispatch.
    To scope a view to a digest-bound role, pass its original sequence numbers
    and the entire slice. Do not assign unobserved local rejections to a role.
    This diagnostic never validates a seal, infers ownership, or scores a task.

    verified follows the journal's successful relay count. qualified also requires
    a known protocol stop and complete usage. blocked counts output-limit replies.
    invalid counts all other unqualified sends. usage includes every send once,
    including blocked replies. The other usage views are overlapping subsets.
    """
    rows = tuple(rows)
    source = rows[0]["source"] if rows else "unknown"
    owned = (
        bool(attempt)
        and type(overflow) is int
        and overflow >= 0
        and (not rows or source in ("fixture", "upstream"))
        and all(
            row["attempt_id"] == attempt
            and row["source"] == source
            and row["sequence"] == rows[0]["sequence"] + offset
            for offset, row in enumerate(rows)
        )
    )
    if owned and sequences is not None:
        rows = tuple(row for row in rows if row["sequence"] in sequences)
        owned = len(rows) == len(sequences) and not overflow
    if not owned:
        # Never charge another attempt, or count a duplicated reservation twice.
        rows, source, overflow = (), "unknown", 0
    sent = [row for row in rows if row["phase"] != "rejected"]
    verified = [row for row in sent if row.get("reason") == "ok"]
    qualified = [row for row in verified if qualified_request(row)]
    blocked = [row for row in sent if row.get("reason") == "output_limit"]
    ordered = owned and _terminal_known(sent, serial is True)
    result = {
        "source": source,
        "client_stop": client_stop_code(client_stop),
        "model_stop": _model_stop(sent[-1]) if ordered and sent else "unknown",
        "sent": len(sent),
        "responses": sum(row["phase"] == "response" for row in sent),
        "verified": len(verified),
        "qualified": len(qualified),
        "rejected": len(rows) - len(sent) + overflow,
        "blocked": len(blocked),
        "invalid": len(sent) - len(qualified) - len(blocked),
        "lengths": sum(_model_stop(row) in _LENGTH for row in sent),
        "usage": _usage(sent),
        "verified_usage": _usage(verified),
        "qualified_usage": _usage(qualified),
        "blocked_usage": _usage(blocked),
    }
    if not result["lengths"]:
        result["cutoff"] = "none"
    elif result["model_stop"] in _LENGTH:
        result["cutoff"] = "final"
    elif result["model_stop"] != "unknown":
        result["cutoff"] = "earlier"
    else:
        result["cutoff"] = "unknown"
    result["outcome"] = _outcome(result) if ordered else "ambiguous"
    return result
