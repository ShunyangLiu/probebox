"""Per-turn usage and API time, taken from the session-cumulative counters adapters report turn after turn."""

from __future__ import annotations

from typing import Any

from probebox.telemetry_usage import (
    _FLOAT_COUNTER_FIELDS,
    _INT_COUNTER_FIELDS,
    _TOKEN_COUNTER_FIELDS,
    UsageMetrics,
    _compact_model_entry,
)

# A counter that falls back means a fresh session began; the request count may legitimately restart.
_RESET_CHECK_FIELDS = (*_TOKEN_COUNTER_FIELDS, *_FLOAT_COUNTER_FIELDS)


def diff_optional_int(current: int | None, previous: int | None) -> int | None:
    """Compute per-turn delta from a session-cumulative integer counter (handles counter resets)."""
    if current is None:
        return None
    if previous is None or current < previous:
        return current
    return current - previous


def _has_counter_reset(current: UsageMetrics, previous: UsageMetrics) -> bool:
    return any(
        getattr(current, f) < getattr(previous, f)
        for f in _RESET_CHECK_FIELDS
        if getattr(current, f) is not None and getattr(previous, f) is not None
    )


def _diff_and_merge_usage(
    current: UsageMetrics,
    previous: UsageMetrics | None,
    *,
    keep_requests: bool = False,
) -> tuple[UsageMetrics, UsageMetrics]:
    """Compute `(turn_delta, merged_baseline)` from a session-cumulative snapshot.

    - If any monotonic counter decreased, treat the entire snapshot as a fresh session reset.
    - If a counter is temporarily `None` in `current`, preserve the last known value in `merged_baseline`.
    """
    if previous is None or _has_counter_reset(current, previous):
        return current, current

    delta_vals: dict[str, Any] = {}
    base_vals: dict[str, Any] = {}

    for f in (*_INT_COUNTER_FIELDS, *_FLOAT_COUNTER_FIELDS):
        c = getattr(current, f)
        p = getattr(previous, f)
        if f == "llm_requests" and keep_requests:
            delta_vals[f] = c
            base_vals[f] = c if c is not None else p
        elif c is None:
            delta_vals[f] = None
            base_vals[f] = p
        else:
            delta = c - p if p is not None else c
            delta_vals[f] = round(delta, 8) if f in _FLOAT_COUNTER_FIELDS else delta
            base_vals[f] = c

    if delta_vals["total_tokens"] is None and delta_vals["input_tokens"] is not None and delta_vals["output_tokens"] is not None:
        delta_vals["total_tokens"] = delta_vals["input_tokens"] + delta_vals["output_tokens"]

    delta_by_model: dict[str, dict[str, Any]] | None = None
    base_by_model: dict[str, dict[str, Any]] | None = None
    if current.by_model or previous.by_model:
        cur_models = current.by_model or {}
        prev_models = previous.by_model or {}
        delta_by_model = {}
        base_by_model = {}
        for mname in dict.fromkeys([*prev_models.keys(), *cur_models.keys()]):
            cur_u = UsageMetrics.from_dict(cur_models.get(mname))
            prev_u = UsageMetrics.from_dict(prev_models.get(mname))
            if cur_u is None:
                if prev_u is not None:
                    base_by_model[mname] = _compact_model_entry(prev_u)
                continue
            dm, bm = _diff_and_merge_usage(cur_u, prev_u, keep_requests=keep_requests)
            delta_by_model[mname] = _compact_model_entry(dm)
            base_by_model[mname] = _compact_model_entry(bm)

    delta_u = UsageMetrics(
        **delta_vals,
        model=current.model,
        source=current.source,
        by_model=delta_by_model or None,
    )
    base_u = UsageMetrics(
        **base_vals,
        model=current.model or previous.model,
        source=current.source or previous.source,
        by_model=base_by_model or None,
    )
    return delta_u, base_u


def diff_usage(
    current: UsageMetrics,
    previous: UsageMetrics | None,
    *,
    keep_requests: bool = False,
) -> UsageMetrics:
    """Compute per-turn incremental usage from a session-cumulative snapshot."""
    delta, _ = _diff_and_merge_usage(current, previous, keep_requests=keep_requests)
    return delta


class SessionUsageTracker:
    """Reusable per-session cumulative usage and API duration delta tracker for HTTP & CLI adapters."""

    def __init__(self) -> None:
        self._usage_baselines: dict[tuple[str, str], UsageMetrics] = {}
        self._api_baselines: dict[tuple[str, str], int] = {}

    def clear(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._usage_baselines.clear()
            self._api_baselines.clear()
            return
        for baselines in (self._usage_baselines, self._api_baselines):
            for key in [k for k in baselines if k[0] == session_id]:
                baselines.pop(key, None)

    def record(
        self,
        *,
        session_id: str,
        provider_session_id: str = "",
        usage: UsageMetrics | None,
        api_duration_ms: int | None = None,
        cumulative: bool,
        keep_requests: bool = False,
    ) -> tuple[UsageMetrics | None, int | None]:
        """Record one turn snapshot and return `(turn_usage, turn_api_duration_ms)`."""
        if not cumulative:
            return usage, api_duration_ms
        key = (session_id, provider_session_id)
        out_usage = usage
        if usage is not None:
            out_usage, next_base = _diff_and_merge_usage(
                usage,
                self._usage_baselines.get(key),
                keep_requests=keep_requests,
            )
            self._usage_baselines[key] = next_base
        out_api = api_duration_ms
        if api_duration_ms is not None:
            out_api = diff_optional_int(api_duration_ms, self._api_baselines.get(key))
            self._api_baselines[key] = api_duration_ms
        return out_usage, out_api
