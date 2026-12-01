"""Aggregated performance across scenarios, and the rows a report shows it in."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from typing import Any

from probebox.telemetry_usage import UsageMetrics, _as_int, sum_usages

Row = tuple[str, list[str]]


def percentile_int(values: list[int], q: float) -> int | None:
    """Compute integer percentile (`q` in [0, 100]): averaged median at p50, nearest-rank elsewhere."""
    if not values:
        return None
    s = sorted(values)
    if q <= 0:
        return s[0]
    if q >= 100:
        return s[-1]
    if q == 50:
        n = len(s)
        mid = n // 2
        if n % 2 == 1:
            return s[mid]
        return int(round((s[mid - 1] + s[mid]) / 2))
    idx = max(0, min(len(s) - 1, math.ceil((q / 100.0) * len(s)) - 1))
    return s[idx]


def _counted(outcome: Any, counter: str, *lists: str) -> int:
    """What `outcome` counted, or else the length of the first of its lists that would show it."""
    value = getattr(outcome, counter, None)
    if isinstance(value, int) and value > 0:
        return value
    return next((len(items) for items in (getattr(outcome, name, None) for name in lists) if items), 0)


def _rounded(value: float | None, digits: int) -> float | None:
    return round(value, digits) if value is not None else None


def summarize_performance(
    outcomes: Iterable[Any],
    *,
    setup_duration_ms: int | None = None,
) -> dict[str, Any]:
    """Aggregate execution latency, turn/tool counts, and token/cost telemetry across scenarios."""
    # Skipped and unstarted (e.g. target setup failed with duration_ms=None) scenarios have no timing.
    executed = [
        o
        for o in outcomes
        if getattr(o, "status", None) != "SKIPPED" and getattr(o, "duration_ms", None) is not None
    ]
    durations = [int(getattr(o, "duration_ms", 0)) for o in executed]
    api_durations = [
        ms
        for o in executed
        for tm in getattr(o, "turn_metrics", None) or []
        if isinstance(tm, Mapping) and (ms := _as_int(tm.get("api_duration_ms"))) is not None
    ]
    scenario_usages = [
        u for u in (UsageMetrics.from_dict(getattr(o, "usage", None)) for o in executed) if u is not None
    ]
    token_totals = [tot for u in scenario_usages if (tot := u.resolved_total_tokens()) is not None]
    # No usage reported is an all-unknown record, so every field reads as missing rather than as 0.
    agg = sum_usages(scenario_usages) or UsageMetrics()

    return {
        "setup_duration_ms": setup_duration_ms,
        "timed_scenarios": len(executed),
        "total_duration_ms": sum(durations) if durations else None,
        "median_duration_ms": percentile_int(durations, 50),
        "p95_duration_ms": percentile_int(durations, 95),
        "mean_duration_ms": int(round(sum(durations) / len(durations))) if durations else None,
        "min_duration_ms": min(durations) if durations else None,
        "max_duration_ms": max(durations) if durations else None,
        "total_api_duration_ms": sum(api_durations) if api_durations else None,
        "total_turns": sum(_counted(o, "turns_count", "turn_metrics", "replies") for o in executed),
        "total_tool_calls": sum(_counted(o, "tool_calls_count", "tool_traces") for o in executed),
        "usage_available_scenarios": sum(1 for u in scenario_usages if u.has_token_data()),
        "input_tokens": agg.input_tokens,
        "output_tokens": agg.output_tokens,
        "cache_read_tokens": agg.cache_read_tokens,
        "cache_write_tokens": agg.cache_write_tokens,
        "reasoning_tokens": agg.reasoning_tokens,
        "total_tokens": agg.total_tokens,
        "avg_tokens_per_scenario": round(sum(token_totals) / len(token_totals), 1) if token_totals else None,
        "median_tokens_per_scenario": percentile_int(token_totals, 50),
        "total_llm_requests": agg.llm_requests,
        "total_cost_usd": _rounded(agg.cost_usd, 6),
        "total_provider_credits": _rounded(agg.provider_credits, 4),
        "models": [m.strip() for m in agg.model.split(",") if m.strip()] if agg.model else [],
        "sources": [s.strip() for s in agg.source.split(",") if s.strip()] if agg.source else [],
    }


def format_duration_ms(ms: int | None) -> str:
    """Format milliseconds into human-readable duration (e.g. `640ms`, `19.4s`, `2m 15s`)."""
    if ms is None:
        return "N/A"
    if ms < 1000:
        return f"{ms}ms"
    secs = ms / 1000.0
    if secs < 60:
        return f"{secs:.1f}s"
    mins = int(secs // 60)
    rem = secs - mins * 60
    return f"{mins}m {rem:.0f}s"


def format_int_or_na(value: int | None) -> str:
    """Format an integer with thousand separators, or `N/A` when unavailable."""
    if value is None:
        return "N/A"
    return f"{value:,}"


def _fmt_total_duration(perf: Mapping[str, Any]) -> str:
    if not perf or perf.get("timed_scenarios", 0) == 0:
        return "N/A"
    total = format_duration_ms(perf.get("total_duration_ms"))
    setup_ms = perf.get("setup_duration_ms")
    return f"{total} (setup {format_duration_ms(setup_ms)})" if isinstance(setup_ms, int) and setup_ms > 0 else total


def _fmt_latency_summary(perf: Mapping[str, Any]) -> str:
    if not perf or perf.get("median_duration_ms") is None:
        return "N/A"
    return f"{format_duration_ms(perf.get('median_duration_ms'))} / {format_duration_ms(perf.get('p95_duration_ms'))}"


def _fmt_tokens_summary(perf: Mapping[str, Any]) -> str:
    if not perf or all(perf.get(key) is None for key in ("total_tokens", "input_tokens", "output_tokens")):
        return "N/A"
    base = (
        f"{format_int_or_na(perf.get('total_tokens'))} "
        f"({format_int_or_na(perf.get('input_tokens'))} / {format_int_or_na(perf.get('output_tokens'))})"
    )
    avail, timed = perf.get("usage_available_scenarios", 0), perf.get("timed_scenarios", 0)
    return f"{base} [{avail}/{timed}]" if timed > 0 and 0 < avail < timed else base


def _fmt_cache_reasoning(perf: Mapping[str, Any]) -> str:
    if not perf or (perf.get("cache_read_tokens") is None and perf.get("reasoning_tokens") is None):
        return "N/A"
    return f"{format_int_or_na(perf.get('cache_read_tokens'))} / {format_int_or_na(perf.get('reasoning_tokens'))}"


def _fmt_avg_median_tokens(perf: Mapping[str, Any]) -> str:
    if not perf or (perf.get("avg_tokens_per_scenario") is None and perf.get("median_tokens_per_scenario") is None):
        return "N/A"
    avg = perf.get("avg_tokens_per_scenario")
    avg_str = f"{avg:,.0f}" if isinstance(avg, (int, float)) else "N/A"
    return f"{avg_str} / {format_int_or_na(perf.get('median_tokens_per_scenario'))}"


def _fmt_cost_usd(perf: Mapping[str, Any]) -> str:
    val = perf.get("total_cost_usd") if perf else None
    return "N/A" if val is None else f"${val:.4f}"


def _fmt_provider_credits(perf: Mapping[str, Any]) -> str:
    val = perf.get("total_provider_credits")
    return "N/A" if val is None else f"{val:.2f}"


def performance_rows(perf_by_target: Mapping[str, Mapping[str, Any]]) -> list[Row]:
    """`metric label, one cell per target` for the performance table.

    Time and token rows appear once any target timed a scenario; each other row only where some target
    reported that metric, so a report never carries a row that says nothing anywhere.
    """
    perfs = list(perf_by_target.values())
    if not any(perf.get("timed_scenarios", 0) > 0 for perf in perfs):
        return []

    def row(label: str, cell: Any) -> Row:
        return label, [cell(perf) for perf in perfs]

    rows = [
        row("Total Duration", _fmt_total_duration),
        row("Median / P95 Scenario Duration", _fmt_latency_summary),
        row("Total Tokens (In / Out)", _fmt_tokens_summary),
    ]
    if any((perf.get("cache_read_tokens") or 0) > 0 or (perf.get("reasoning_tokens") or 0) > 0 for perf in perfs):
        rows.append(row("Cache Read / Reasoning Tokens", _fmt_cache_reasoning))
    if any(perf.get("usage_available_scenarios", 0) > 0 for perf in perfs):
        rows.append(row("Avg / Median Tokens per Scenario", _fmt_avg_median_tokens))
    if any(perf.get("total_cost_usd") is not None for perf in perfs):
        rows.append(row("Reported Cost (USD)", _fmt_cost_usd))
    if any(perf.get("total_provider_credits") is not None for perf in perfs):
        rows.append(row("Provider Credits", _fmt_provider_credits))
    return rows
