"""Reconcile a sealed model journal against the controller's independent run identity."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict

from probebox.receipt_transport import valid_transport
from probebox.request_receipts import MAX_BODY, ModelRoute

_TOKENS = ("input_tokens", "output_tokens", "total_tokens")
_COUNTER_MAX = 2**63 - 1
_BASE = {
    "attempt_id",
    "sequence",
    "source",
    "started_ms",
    "protocol",
    "phase",
    "requested_model",
    "forwarded_model",
    "returned_model",
    "model_state",
    "complete",
    "http_status",
    "stop_reason",
    *_TOKENS,
}
_BOUND = {"streamed", "output_limit", "offered"}
_ENDED = {"reason", "ended_ms", "relay_status"}
_STOPS = {
    "chat": {"stop", "length", "function_call", "tool_calls", "content_filter"},
    "messages": {"end_turn", "max_tokens", "stop_sequence", "tool_use", "pause_turn", "refusal"},
    "responses": {"completed"},
}
_PARTIAL = {
    None,
    "unknown",
    "incomplete",
    "failed",
    "cancelled",
    "error",
    "max_output_tokens",
    "content_filter",
}


def _require(test: bool) -> None:
    if not test:
        raise ValueError("Inconsistent model request journal")


def _integer(value, minimum=0) -> bool:
    return type(value) is int and value >= minimum


def _unique(pairs: list[tuple]) -> dict:
    result = dict(pairs)
    _require(len(result) == len(pairs))
    return result


def _response(row: dict, route: ModelRoute) -> None:
    """Validate the outcomes in dispatch order. Only a parsed HTTP 200 can carry response facts."""
    status, reason = row["http_status"], row.get("reason")
    if row["phase"] == "response":
        _require(_integer(status, 100) and status <= 599)
        _require(row["relay_status"] == (200 if reason == "ok" else 502))
        _require((status != 200) == (reason == "http_error"))
    else:
        _require(status is None)

    state, model = row["model_state"], row["returned_model"]
    stop, complete = row["stop_reason"], row["complete"]
    inputs, outputs, total = counts = tuple(row[key] for key in _TOKENS)
    if status != 200 or reason == "invalid_response":
        _require(state == "missing" and model is None and stop is None and complete is False)
        _require(all(n is None for n in counts))
        return
    _require(state in ("matched", "missing", "ambiguous", "mismatch"))
    _require(model in route.allowed_returns if state == "matched" else model is None)
    _require(
        type(complete) is bool and stop in _STOPS[route.protocol] | ({"unknown"} if complete else _PARTIAL)
    )
    _require(all(n is None or _integer(n) for n in counts))
    # Messages may combine base input, cache creation and cache read counters.
    _require((inputs or 0) <= _COUNTER_MAX * (3 if route.protocol == "messages" else 1))
    _require((outputs or 0) <= _COUNTER_MAX)
    if total is not None:
        _require(total >= (inputs or 0) + (outputs or 0))
        if inputs is not None and outputs is not None:
            _require(total == inputs + outputs)
        else:
            _require(total <= _COUNTER_MAX)
    if not complete:
        _require(reason == "incomplete_response")
    elif state != "matched":
        _require(reason == "response_model")
    elif outputs is not None and outputs > row["output_limit"]:
        _require(reason == "output_limit")
    else:
        _require(reason == "ok")


def _dispatch(row: dict, route: ModelRoute, reserved: int, elapsed: int) -> None:
    phase, reason = row["phase"], row.get("reason")
    _require(phase in ("pending", "rejected", "unknown", "response"))
    sent = phase != "rejected"
    bound = sent or reason in ("request_limit", "attempt_blocked")
    keys = _BASE | (_BOUND if bound else set()) | (_ENDED if phase != "pending" else set())
    if sent and "observation_sha256" in row:
        _require(re.fullmatch("[a-f0-9]{64}", row["observation_sha256"]) is not None)
        keys.add("observation_sha256")
    if phase == "unknown" and "transport" in row:
        _require(valid_transport(row["transport"], row))
        keys.add("transport")
    _require(row.keys() == keys)
    if phase != "pending":
        _require(_integer(row["ended_ms"], row["started_ms"]) and row["ended_ms"] <= elapsed)
        _require(_integer(row["relay_status"]))
    if not sent:
        _require(reason in ("route", "model", "invalid_request", "request_limit", "attempt_blocked"))
        _require(row["relay_status"] == {"request_limit": 429, "attempt_blocked": 409}.get(reason, 400))
    elif phase == "unknown":
        _require(reason == "transport_error" and row["relay_status"] == 502)
    if not sent and reason == "route":
        _require(row["protocol"] != route.protocol and row["protocol"] in (*_STOPS, None))
    else:
        _require(row["protocol"] == route.protocol)
    _require(row["requested_model"] == (route.requested if bound else None))
    _require(row["forwarded_model"] == (route.forwarded if sent else None))
    if bound:
        _require(
            reserved == route.max_requests if reason == "request_limit" else reserved < route.max_requests
        )
        _require(type(row["streamed"]) is bool)
        _require(_integer(row["output_limit"], 1) and row["output_limit"] <= route.max_output_tokens)
        tools = row["offered"]
        _require(isinstance(tools, dict) and tools.keys() == {"count", "primary", "shadow"})
        _require(type(tools["primary"]) is bool and type(tools["shadow"]) is bool)
        _require(
            _integer(tools["count"], tools["primary"] + tools["shadow"]) and tools["count"] <= MAX_BODY // 2
        )
    _response(row, route)


def _audit(raw: bytes, summary: dict, route: ModelRoute, attempt: str, source: str) -> bool:
    _require(isinstance(raw, bytes) and (not raw or raw.endswith(b"\n")))
    _require(isinstance(summary, dict) and isinstance(route, ModelRoute))
    _require(source in ("fixture", "upstream") and re.fullmatch("[a-f0-9]{32}", attempt) is not None)
    elapsed, overflow = summary["elapsed_ms"], summary["overflow"]
    _require(_integer(elapsed) and _integer(overflow))
    lines = raw.splitlines()
    _require(
        len(lines) <= route.max_requests + 32 and (not overflow or len(lines) == route.max_requests + 32)
    )
    sent = []
    earliest = 0
    blocked = None
    for number, line in enumerate(lines, 1):
        row = json.loads(line.decode("utf-8"), object_pairs_hook=_unique)
        _require(isinstance(row, dict) and row["attempt_id"] == attempt and row["source"] == source)
        _require(_integer(row["sequence"]) and row["sequence"] == number)
        _require(_integer(row["started_ms"], earliest) and row["started_ms"] <= elapsed)
        _dispatch(row, route, len(sent), elapsed)
        # Admissions are serialized. Forwarded requests can finish in any order.
        earliest = row["started_ms"]
        if row["phase"] == "rejected":
            earliest = row["ended_ms"]
            if row["reason"] == "attempt_blocked":
                _require(blocked is not None and blocked <= row["started_ms"])
        else:
            # Equal milliseconds can be concurrent. Already admitted requests may finish late.
            _require(blocked is None or row["started_ms"] <= blocked)
            if row["phase"] != "pending" and (
                row["reason"] != "ok"
                or any(row[k] is None for k in _TOKENS)
                or row["stop_reason"] == "unknown"
            ):
                blocked = min(blocked, row["ended_ms"]) if blocked is not None else row["ended_ms"]
            sent.append(row)

    _require(len({"observation_sha256" in row for row in sent}) <= 1)
    usage = {}
    for key in _TOKENS:
        amounts = [r[key] for r in sent if r[key] is not None]
        usage[key] = {"reported": sum(amounts) if amounts else None, "missing": len(sent) - len(amounts)}
    responses = sum(r["phase"] == "response" for r in sent)
    verified = sum(r.get("reason") == "ok" for r in sent)
    rejected = len(lines) - len(sent) + overflow
    matched = bool(sent) and not rejected and verified == len(sent)
    complete = bool(sent) and all(not entry["missing"] for entry in usage.values())
    expected = {
        "attempt_id": attempt,
        "source": source,
        "route": asdict(route),
        "elapsed_ms": elapsed,
        "trace_sha256": hashlib.sha256(raw).hexdigest(),
        "rows": len(lines),
        "reserved": len(sent),
        "responses": responses,
        "unknown": len(sent) - responses,
        "verified": verified,
        "overflow": overflow,
        "rejected": rejected,
        "all_matched": matched,
        "usage": usage,
        "usage_complete": complete,
    }
    # JSON compares tuple/list aliases consistently while distinguishing true, 1, and 1.0.
    _require(json.dumps(summary, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True))
    return matched and complete and all(row["stop_reason"] in _STOPS[route.protocol] for row in sent)


def audit_journal(raw: bytes, summary: dict, *, route: ModelRoute, attempt: str, source: str) -> bool:
    """Raise on inconsistent evidence, return False for a valid but unsuccessful attempt.

    True attests completeness only for the supplied source. A fixture is a local self-test.
    The digest checks consistency, not authenticity of the independently trusted controller.
    """
    try:
        return _audit(raw, summary, route, attempt, source)
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise ValueError("Invalid model request journal") from None
