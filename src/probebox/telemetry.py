"""Unified execution speed, token usage, and cost telemetry for ProbeBox."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return int(round(value))
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            return int(s)
        except ValueError:
            try:
                f = float(s)
                return int(round(f)) if math.isfinite(f) else None
            except ValueError:
                return None
    return None


def _as_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        f = float(value)
        return f if math.isfinite(f) else None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            f = float(s)
            return f if math.isfinite(f) else None
        except ValueError:
            return None
    return None


def _first_int(mapping: Mapping[str, Any], *keys: str) -> int | None:
    for key in keys:
        if key in mapping:
            val = _as_int(mapping.get(key))
            if val is not None:
                return val
    return None


def _first_float(mapping: Mapping[str, Any], *keys: str) -> float | None:
    for key in keys:
        if key in mapping:
            val = _as_float(mapping.get(key))
            if val is not None:
                return val
    return None


def _nested_int(mapping: Mapping[str, Any], outer: str, *inner_keys: str) -> int | None:
    sub = mapping.get(outer)
    if isinstance(sub, Mapping):
        return _first_int(sub, *inner_keys)
    return None


@dataclass
class UsageMetrics:
    """Normalized token and cost usage across OpenAI, Anthropic/Claude, Gemini, and agent SDKs.

    Semantics:
      - `input_tokens`: Total input tokens (INCLUDING cache_read and cache_write).
      - `output_tokens`: Total output tokens (INCLUDING reasoning/thinking tokens).
      - `total_tokens`: Explicit provider total if supplied, otherwise `input_tokens + output_tokens`.
      - Missing metrics stay `None` (never coerced to 0) so reports distinguish 0 vs N/A.
    """

    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    reasoning_tokens: int | None = None
    total_tokens: int | None = None
    llm_requests: int | None = None
    cost_usd: float | None = None
    provider_credits: float | None = None
    model: str | None = None
    source: str | None = None
    by_model: dict[str, dict[str, Any]] | None = None

    def has_token_data(self) -> bool:
        return (
            self.input_tokens is not None
            or self.output_tokens is not None
            or self.total_tokens is not None
        )

    def has_any_metric(self) -> bool:
        return (
            self.has_token_data()
            or self.cost_usd is not None
            or self.provider_credits is not None
            or self.llm_requests is not None
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "total_tokens": self.total_tokens,
            "llm_requests": self.llm_requests,
            "cost_usd": round(self.cost_usd, 8) if self.cost_usd is not None else None,
            "provider_credits": (
                round(self.provider_credits, 6) if self.provider_credits is not None else None
            ),
            "model": self.model,
            "source": self.source,
        }
        if self.by_model:
            out["by_model"] = self.by_model
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any] | None) -> UsageMetrics | None:
        if not isinstance(raw, Mapping) or not raw:
            return None
        by_model_raw = raw.get("by_model")
        by_model = (
            {str(k): dict(v) for k, v in by_model_raw.items() if isinstance(v, Mapping)}
            if isinstance(by_model_raw, Mapping)
            else None
        )
        u = cls(
            input_tokens=_as_int(raw.get("input_tokens")),
            output_tokens=_as_int(raw.get("output_tokens")),
            cache_read_tokens=_as_int(raw.get("cache_read_tokens")),
            cache_write_tokens=_as_int(raw.get("cache_write_tokens")),
            reasoning_tokens=_as_int(raw.get("reasoning_tokens")),
            total_tokens=_as_int(raw.get("total_tokens")),
            llm_requests=_as_int(raw.get("llm_requests")),
            cost_usd=_as_float(raw.get("cost_usd")),
            provider_credits=_as_float(raw.get("provider_credits")),
            model=str(raw["model"]) if raw.get("model") else None,
            source=str(raw["source"]) if raw.get("source") else None,
            by_model=by_model or None,
        )
        return u if u.has_any_metric() else None


@dataclass
class TurnMetrics:
    """Per-step execution timing and optional token usage for one `TargetAdapter.send()` call."""

    step_index: int
    session_id: str
    duration_ms: int
    api_duration_ms: int | None = None
    tool_calls_count: int = 0
    usage: dict[str, Any] | None = None
    status: str = "ok"
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "step_index": self.step_index,
            "session_id": self.session_id,
            "duration_ms": self.duration_ms,
            "api_duration_ms": self.api_duration_ms,
            "tool_calls_count": self.tool_calls_count,
            "usage": self.usage,
            "status": self.status,
        }
        if self.error is not None:
            out["error"] = self.error
        return out


_ANTHROPIC_CACHE_KEYS = frozenset(
    {
        "cache_read_input_tokens",
        "cache_creation_input_tokens",
        "cacheReadInputTokens",
        "cacheCreationInputTokens",
    }
)


def normalize_usage_dict(
    raw: Any,
    *,
    source: str | None = None,
    model: str | None = None,
    cost_usd: float | None = None,
    llm_requests: int | None = None,
    provider_credits: float | None = None,
    cache_is_disjoint: bool | None = None,
) -> UsageMetrics | None:
    """Normalize heterogeneous LLM/SDK usage payloads into a unified `UsageMetrics`.

    Supports:
      - OpenAI / DeepSeek / OpenRouter Chat Completions & Responses API
      - OpenAI Agents SDK (`context_wrapper.usage`)
      - Anthropic / Claude Code (`usage` and `modelUsage` entries)
      - LangChain / LangGraph (`usage_metadata` / `token_usage`)
      - CrewAI (`CrewOutput.token_usage`)
      - Browser Use (`AgentHistoryList.usage`)
      - Already-normalized `UsageMetrics.to_dict()` (idempotent)
    """
    if isinstance(raw, UsageMetrics):
        if source and not raw.source:
            raw.source = source
        if model and not raw.model:
            raw.model = model
        return raw if raw.has_any_metric() else None

    if not isinstance(raw, Mapping):
        raw_map: Mapping[str, Any] = {}
    else:
        raw_map = raw

    raw_input = _first_int(
        raw_map,
        "input_tokens",
        "prompt_tokens",
        "inputTokens",
        "promptTokens",
        "total_prompt_tokens",
        "prompt",
        "input",
    )
    raw_output = _first_int(
        raw_map,
        "output_tokens",
        "completion_tokens",
        "outputTokens",
        "completionTokens",
        "total_completion_tokens",
        "candidates",
        "output",
    )
    raw_total = _first_int(raw_map, "total_tokens", "totalTokens", "total")

    cache_read = _first_int(
        raw_map,
        "cache_read_tokens",
        "cache_read_input_tokens",
        "cacheReadInputTokens",
        "cached_tokens",
        "cached_input_tokens",
        "cached_prompt_tokens",
        "total_prompt_cached_tokens",
        "cached",
    )
    if cache_read is None:
        cache_read = _nested_int(raw_map, "prompt_tokens_details", "cached_tokens")
    if cache_read is None:
        cache_read = _nested_int(raw_map, "input_tokens_details", "cached_tokens")
    if cache_read is None:
        cache_read = _nested_int(raw_map, "input_token_details", "cache_read")

    cache_write = _first_int(
        raw_map,
        "cache_write_tokens",
        "cache_creation_input_tokens",
        "cacheCreationInputTokens",
        "total_prompt_cache_creation_tokens",
    )
    if cache_write is None:
        cache_write = _nested_int(raw_map, "input_token_details", "cache_creation")

    reasoning = _first_int(
        raw_map,
        "reasoning_tokens",
        "thinking_tokens",
        "thinkingTokens",
        "thoughts",
    )
    if reasoning is None:
        reasoning = _nested_int(raw_map, "completion_tokens_details", "reasoning_tokens")
    if reasoning is None:
        reasoning = _nested_int(raw_map, "output_tokens_details", "reasoning_tokens", "thinking_tokens")
    if reasoning is None:
        reasoning = _nested_int(raw_map, "output_token_details", "reasoning")

    # Anthropic/Claude APIs report `input_tokens` excluding cache read/write tokens (and omit `total_tokens`).
    # OpenAI/DeepSeek/LangChain report `prompt_tokens`/`input_tokens` already including cached tokens.
    if cache_is_disjoint is None:
        has_anthropic_cache = any(k in raw_map for k in _ANTHROPIC_CACHE_KEYS)
        disjoint = bool(has_anthropic_cache and raw_total is None)
    else:
        disjoint = cache_is_disjoint

    norm_input = raw_input
    if disjoint and (raw_input is not None or cache_read is not None or cache_write is not None):
        norm_input = (raw_input or 0) + (cache_read or 0) + (cache_write or 0)

    norm_total = raw_total
    if norm_total is None and norm_input is not None and raw_output is not None:
        norm_total = norm_input + raw_output

    resolved_requests = llm_requests
    if resolved_requests is None:
        resolved_requests = _first_int(
            raw_map,
            "llm_requests",
            "requests",
            "successful_requests",
            "entry_count",
            "totalRequests",
            "num_turns",
            "rounds",
        )

    resolved_cost = cost_usd
    if resolved_cost is None:
        resolved_cost = _first_float(
            raw_map,
            "cost_usd",
            "total_cost_usd",
            "costUSD",
            "total_cost",
            "cost",
        )

    resolved_credits = provider_credits
    if resolved_credits is None:
        resolved_credits = _first_float(raw_map, "provider_credits", "credit_usage", "credits")

    resolved_model = model or (
        str(raw_map.get("model") or raw_map.get("canonicalModel"))
        if (raw_map.get("model") or raw_map.get("canonicalModel"))
        else None
    )
    resolved_source = source or (str(raw_map["source"]) if raw_map.get("source") else None)

    by_model_raw = raw_map.get("by_model")
    by_model = (
        {str(k): dict(v) for k, v in by_model_raw.items() if isinstance(v, Mapping)}
        if isinstance(by_model_raw, Mapping)
        else None
    )

    metrics = UsageMetrics(
        input_tokens=norm_input,
        output_tokens=raw_output,
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
        reasoning_tokens=reasoning,
        total_tokens=norm_total,
        llm_requests=resolved_requests,
        cost_usd=resolved_cost,
        provider_credits=resolved_credits,
        model=resolved_model,
        source=resolved_source,
        by_model=by_model or None,
    )
    return metrics if metrics.has_any_metric() else None


def normalize_claude_model_usage(
    model_usage: Mapping[str, Any],
    *,
    total_cost_usd: float | None = None,
    llm_requests: int | None = None,
) -> UsageMetrics | None:
    """Normalize Claude Code's `modelUsage` dictionary (covers main + subagent models)."""
    if not isinstance(model_usage, Mapping) or not model_usage:
        return None
    per_model_items: list[UsageMetrics] = []
    by_model: dict[str, dict[str, Any]] = {}
    for model_name, entry in model_usage.items():
        if not isinstance(entry, Mapping):
            continue
        m = normalize_usage_dict(
            entry,
            source="claude_model_usage",
            model=str(entry.get("canonicalModel") or model_name),
            cache_is_disjoint=True,
        )
        if m is not None:
            per_model_items.append(m)
            by_model[str(model_name)] = {
                "input_tokens": m.input_tokens,
                "output_tokens": m.output_tokens,
                "cache_read_tokens": m.cache_read_tokens,
                "cache_write_tokens": m.cache_write_tokens,
                "reasoning_tokens": m.reasoning_tokens,
                "total_tokens": m.total_tokens,
                "cost_usd": round(m.cost_usd, 8) if m.cost_usd is not None else None,
            }
    if not per_model_items:
        return None
    combined = sum_usages(per_model_items)
    if combined is None:
        return None
    if total_cost_usd is not None:
        combined.cost_usd = total_cost_usd
    if llm_requests is not None:
        combined.llm_requests = llm_requests
    combined.source = "claude_model_usage"
    combined.by_model = by_model
    return combined


def normalize_gemini_stats(stats: Mapping[str, Any]) -> tuple[UsageMetrics | None, int | None]:
    """Normalize Gemini CLI `--output-format json` `stats` block into `(usage, api_duration_ms)`."""
    models = stats.get("models")
    if not isinstance(models, Mapping) or not models:
        return None, None
    items: list[UsageMetrics] = []
    by_model: dict[str, dict[str, Any]] = {}
    total_api_ms: int | None = None
    for model_name, entry in models.items():
        if not isinstance(entry, Mapping):
            continue
        tokens = entry.get("tokens")
        api_info = entry.get("api")
        reqs = _first_int(api_info, "totalRequests") if isinstance(api_info, Mapping) else None
        lat = _first_int(api_info, "totalLatencyMs") if isinstance(api_info, Mapping) else None
        if lat is not None:
            total_api_ms = (total_api_ms or 0) + lat
        m = normalize_usage_dict(
            tokens if isinstance(tokens, Mapping) else {},
            source="gemini_stats",
            model=str(model_name),
            llm_requests=reqs,
            cache_is_disjoint=False,
        )
        if m is not None:
            items.append(m)
            by_model[str(model_name)] = {
                "input_tokens": m.input_tokens,
                "output_tokens": m.output_tokens,
                "cache_read_tokens": m.cache_read_tokens,
                "reasoning_tokens": m.reasoning_tokens,
                "total_tokens": m.total_tokens,
                "llm_requests": m.llm_requests,
            }
    combined = sum_usages(items)
    if combined is not None:
        combined.source = "gemini_stats"
        combined.by_model = by_model
    return combined, total_api_ms


def _sum_opt_int(values: list[int | None]) -> int | None:
    present = [v for v in values if v is not None]
    return sum(present) if present else None


def _sum_opt_float(values: list[float | None]) -> float | None:
    present = [v for v in values if v is not None]
    return sum(present) if present else None


def sum_usages(items: Iterable[UsageMetrics | Mapping[str, Any] | None]) -> UsageMetrics | None:
    """Aggregate multiple per-turn or per-scenario usage entries while preserving `None` for missing fields."""
    parsed: list[UsageMetrics] = []
    for item in items:
        if item is None:
            continue
        if isinstance(item, UsageMetrics):
            if item.has_any_metric():
                parsed.append(item)
        elif isinstance(item, Mapping):
            u = UsageMetrics.from_dict(item)
            if u is not None:
                parsed.append(u)
    if not parsed:
        return None

    in_tok = _sum_opt_int([u.input_tokens for u in parsed])
    out_tok = _sum_opt_int([u.output_tokens for u in parsed])
    cache_read = _sum_opt_int([u.cache_read_tokens for u in parsed])
    cache_write = _sum_opt_int([u.cache_write_tokens for u in parsed])
    reasoning = _sum_opt_int([u.reasoning_tokens for u in parsed])
    tot_tok = _sum_opt_int([u.total_tokens for u in parsed])
    if tot_tok is None and in_tok is not None and out_tok is not None:
        tot_tok = in_tok + out_tok
    reqs = _sum_opt_int([u.llm_requests for u in parsed])
    cost = _sum_opt_float([u.cost_usd for u in parsed])
    credits = _sum_opt_float([u.provider_credits for u in parsed])

    models: list[str] = []
    sources: list[str] = []
    for u in parsed:
        if u.model:
            for part in u.model.split(","):
                p = part.strip()
                if p and p not in models:
                    models.append(p)
        if u.source:
            for part in u.source.split(","):
                p = part.strip()
                if p and p not in sources:
                    sources.append(p)

    return UsageMetrics(
        input_tokens=in_tok,
        output_tokens=out_tok,
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
        reasoning_tokens=reasoning,
        total_tokens=tot_tok,
        llm_requests=reqs,
        cost_usd=cost,
        provider_credits=credits,
        model=",".join(models) if models else None,
        source=",".join(sources) if sources else None,
    )


def diff_optional_int(current: int | None, previous: int | None) -> int | None:
    """Compute per-turn delta from a session-cumulative integer counter (handles counter resets)."""
    if current is None:
        return None
    if previous is None:
        return current
    if current < previous:
        return current
    return current - previous


def _diff_opt_float(current: float | None, previous: float | None) -> float | None:
    if current is None:
        return None
    if previous is None:
        return current
    if current < previous:
        return current
    return round(current - previous, 8)


def diff_usage(
    current: UsageMetrics,
    previous: UsageMetrics | None,
    *,
    keep_requests: bool = False,
) -> UsageMetrics:
    """Compute per-turn incremental usage from a session-cumulative snapshot.

    If the provider reset its counters (i.e. `current` dropped below `previous`),
    `current` is returned as-is rather than clamping to zero.
    """
    if previous is None:
        return current

    counter_reset = (
        (
            current.total_tokens is not None
            and previous.total_tokens is not None
            and current.total_tokens < previous.total_tokens
        )
        or (
            current.input_tokens is not None
            and previous.input_tokens is not None
            and current.input_tokens < previous.input_tokens
        )
    )
    if counter_reset:
        return current

    d_in = diff_optional_int(current.input_tokens, previous.input_tokens)
    d_out = diff_optional_int(current.output_tokens, previous.output_tokens)
    d_cr = diff_optional_int(current.cache_read_tokens, previous.cache_read_tokens)
    d_cw = diff_optional_int(current.cache_write_tokens, previous.cache_write_tokens)
    d_rs = diff_optional_int(current.reasoning_tokens, previous.reasoning_tokens)
    d_tot = diff_optional_int(current.total_tokens, previous.total_tokens)
    if d_tot is None and d_in is not None and d_out is not None:
        d_tot = d_in + d_out
    d_req = (
        current.llm_requests
        if keep_requests
        else diff_optional_int(current.llm_requests, previous.llm_requests)
    )
    d_cost = _diff_opt_float(current.cost_usd, previous.cost_usd)
    d_cred = _diff_opt_float(current.provider_credits, previous.provider_credits)

    d_by_model: dict[str, dict[str, Any]] | None = None
    if current.by_model:
        prev_models = previous.by_model or {}
        d_by_model = {}
        for mname, mvals in current.by_model.items():
            pvals = prev_models.get(mname) or {}
            d_by_model[mname] = {
                "input_tokens": diff_optional_int(
                    _as_int(mvals.get("input_tokens")), _as_int(pvals.get("input_tokens"))
                ),
                "output_tokens": diff_optional_int(
                    _as_int(mvals.get("output_tokens")), _as_int(pvals.get("output_tokens"))
                ),
                "cache_read_tokens": diff_optional_int(
                    _as_int(mvals.get("cache_read_tokens")), _as_int(pvals.get("cache_read_tokens"))
                ),
                "cache_write_tokens": diff_optional_int(
                    _as_int(mvals.get("cache_write_tokens")), _as_int(pvals.get("cache_write_tokens"))
                ),
                "reasoning_tokens": diff_optional_int(
                    _as_int(mvals.get("reasoning_tokens")), _as_int(pvals.get("reasoning_tokens"))
                ),
                "total_tokens": diff_optional_int(
                    _as_int(mvals.get("total_tokens")), _as_int(pvals.get("total_tokens"))
                ),
                "cost_usd": _diff_opt_float(
                    _as_float(mvals.get("cost_usd")), _as_float(pvals.get("cost_usd"))
                ),
            }

    return UsageMetrics(
        input_tokens=d_in,
        output_tokens=d_out,
        cache_read_tokens=d_cr,
        cache_write_tokens=d_cw,
        reasoning_tokens=d_rs,
        total_tokens=d_tot,
        llm_requests=d_req,
        cost_usd=d_cost,
        provider_credits=d_cred,
        model=current.model,
        source=current.source,
        by_model=d_by_model,
    )


def percentile_int(values: list[int], q: float) -> int | None:
    """Nearest-rank percentile (`q` in [0, 100]) for non-empty integer lists."""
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


def summarize_performance(
    outcomes: Iterable[Any],
    *,
    setup_duration_ms: int | None = None,
) -> dict[str, Any]:
    """Aggregate execution latency, turn/tool counts, and token/cost telemetry across scenarios."""
    outcome_list = list(outcomes)
    executed = [o for o in outcome_list if getattr(o, "status", None) != "SKIPPED"]
    durations = [int(getattr(o, "duration_ms", 0) or 0) for o in executed]

    total_turns = 0
    total_tool_calls = 0
    api_durations: list[int] = []
    scenario_usages: list[UsageMetrics] = []
    token_totals_per_scenario: list[int] = []

    for o in executed:
        tmetrics = getattr(o, "turn_metrics", None) or []
        turns_n = getattr(o, "turns_count", None)
        if isinstance(turns_n, int) and turns_n > 0:
            total_turns += turns_n
        else:
            total_turns += len(tmetrics) or len(getattr(o, "replies", None) or [])

        tc_n = getattr(o, "tool_calls_count", None)
        if isinstance(tc_n, int) and tc_n > 0:
            total_tool_calls += tc_n
        else:
            total_tool_calls += len(getattr(o, "tool_traces", None) or [])

        for tm in tmetrics:
            if isinstance(tm, Mapping):
                api_ms = _as_int(tm.get("api_duration_ms"))
                if api_ms is not None:
                    api_durations.append(api_ms)

        u = UsageMetrics.from_dict(getattr(o, "usage", None))
        if u is not None:
            scenario_usages.append(u)
            if u.has_token_data():
                tot = u.total_tokens
                if tot is None and u.input_tokens is not None and u.output_tokens is not None:
                    tot = u.input_tokens + u.output_tokens
                if tot is not None:
                    token_totals_per_scenario.append(tot)

    agg_usage = sum_usages(scenario_usages)
    usage_avail = sum(1 for u in scenario_usages if u.has_token_data())
    timed_count = len(executed)

    models: list[str] = []
    sources: list[str] = []
    if agg_usage is not None:
        if agg_usage.model:
            models = [m.strip() for m in agg_usage.model.split(",") if m.strip()]
        if agg_usage.source:
            sources = [s.strip() for s in agg_usage.source.split(",") if s.strip()]

    total_tokens = agg_usage.total_tokens if agg_usage is not None else None
    avg_tokens = (
        round(total_tokens / usage_avail, 1)
        if (total_tokens is not None and usage_avail > 0)
        else None
    )

    return {
        "setup_duration_ms": setup_duration_ms,
        "timed_scenarios": timed_count,
        "total_duration_ms": sum(durations) if durations else 0,
        "median_duration_ms": percentile_int(durations, 50),
        "p95_duration_ms": percentile_int(durations, 95),
        "mean_duration_ms": int(round(sum(durations) / len(durations))) if durations else None,
        "min_duration_ms": min(durations) if durations else None,
        "max_duration_ms": max(durations) if durations else None,
        "total_api_duration_ms": sum(api_durations) if api_durations else None,
        "total_turns": total_turns,
        "total_tool_calls": total_tool_calls,
        "usage_available_scenarios": usage_avail,
        "input_tokens": agg_usage.input_tokens if agg_usage else None,
        "output_tokens": agg_usage.output_tokens if agg_usage else None,
        "cache_read_tokens": agg_usage.cache_read_tokens if agg_usage else None,
        "cache_write_tokens": agg_usage.cache_write_tokens if agg_usage else None,
        "reasoning_tokens": agg_usage.reasoning_tokens if agg_usage else None,
        "total_tokens": total_tokens,
        "avg_tokens_per_scenario": avg_tokens,
        "median_tokens_per_scenario": percentile_int(token_totals_per_scenario, 50),
        "total_llm_requests": agg_usage.llm_requests if agg_usage else None,
        "total_cost_usd": (
            round(agg_usage.cost_usd, 6)
            if (agg_usage and agg_usage.cost_usd is not None)
            else None
        ),
        "total_provider_credits": (
            round(agg_usage.provider_credits, 4)
            if (agg_usage and agg_usage.provider_credits is not None)
            else None
        ),
        "models": models,
        "sources": sources,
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
