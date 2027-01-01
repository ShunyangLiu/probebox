"""Closed-vocabulary diagnostics for a failed exchange with a trusted host transport."""

from __future__ import annotations

from probebox.receipt_response import response_facts

_STAGES = ("connect", "send", "headers", "body")
_CAUSES = ("timeout", "deadline", "disconnected", "truncated", "protocol", "io")
_FIELDS = {"stage", "cause", "upstream_status", "body_started", "observed_usage"}
_TOKENS = ("input_tokens", "output_tokens", "total_tokens")


class TransportFailure(Exception):
    """Report the last transport stage. Any captured stream bytes stay in host memory."""

    def __init__(
        self,
        stage: str,
        cause: str,
        *,
        upstream_status: int | None = None,
        body_started: bool = False,
        partial: bytes = b"",
        streamed: bool = False,
    ) -> None:
        super().__init__("Model transport failed")
        self.stage = stage
        self.cause = cause
        self.upstream_status = upstream_status
        self.body_started = body_started
        self.partial = partial
        self.streamed = streamed


def _valid_usage(usage: object, limit: int) -> bool:
    return (
        type(usage) is dict
        and usage.keys() == set(_TOKENS)
        and all(type(n) is int and 0 <= n < 2**63 for n in usage.values())
        and usage["output_tokens"] <= limit
        and usage["input_tokens"] + usage["output_tokens"] == usage["total_tokens"]
    )


def valid_transport(value: object, row: dict) -> bool:
    """Check the exact allowed fields and their consistency with one failed reservation."""
    if type(value) is not dict or value.keys() != _FIELDS:
        return False
    stage, cause = value["stage"], value["cause"]
    status, started, usage = value["upstream_status"], value["body_started"], value["observed_usage"]
    if type(stage) is not str or stage not in _STAGES or type(cause) is not str or cause not in _CAUSES:
        return False
    if stage != "body":
        return status is None and started is False and usage is None
    if type(status) is not int or status != 200 or type(started) is not bool:
        return False
    return usage is None or (
        started
        and row["protocol"] == "responses"
        and row["streamed"] is True
        and _valid_usage(usage, row["output_limit"])
    )


def transport_diagnostic(
    error: Exception, row: dict, *, allowed_models: tuple[str, ...], max_response: int
) -> dict | None:
    """Reduce host metadata without copying exception text, request data or response bodies."""
    if type(error) is not TransportFailure:
        return None
    fields = vars(error)
    result = {k: fields.get(k) for k in _FIELDS}
    result["observed_usage"] = None
    partial, streamed = fields.get("partial"), fields.get("streamed")
    if (
        not valid_transport(result, row)
        or type(partial) is not bytes
        or type(streamed) is not bool
        or (partial and not result["body_started"])
    ):
        return None
    # A complete terminal event can arrive before an HTTP framing failure. Its counters
    # can help reconcile a later invoice, but cannot close this request or fund another.
    if row["protocol"] == "responses" and row["streamed"] and streamed and 0 < len(partial) <= max_response:
        facts = response_facts("responses", partial, streamed=True, allowed_models=frozenset(allowed_models))
        usage = {k: facts[k] for k in _TOKENS}
        if (
            facts["complete"]
            and facts["stop_reason"] == "completed"
            and facts["model_state"] == "matched"
            and _valid_usage(usage, row["output_limit"])
        ):
            result["observed_usage"] = usage
    return result
