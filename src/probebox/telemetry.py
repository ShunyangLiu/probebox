"""Unified execution speed, token usage, and cost telemetry for ProbeBox."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

_INT_COUNTER_FIELDS = (
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cache_write_tokens",
    "reasoning_tokens",
    "total_tokens",
    "llm_requests",
)
_FLOAT_COUNTER_FIELDS = ("cost_usd", "provider_credits")
_RESET_CHECK_FIELDS = (
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cache_write_tokens",
    "reasoning_tokens",
    "total_tokens",
    "cost_usd",
    "provider_credits",
)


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

    def resolved_total_tokens(self) -> int | None:
        """Return explicit `total_tokens`, or `input_tokens + output_tokens` when both are known."""
        if self.total_tokens is not None:
            return self.total_tokens
        if self.input_tokens is not None and self.output_tokens is not None:
            return self.input_tokens + self.output_tokens
        return None

    def has_token_data(self) -> bool:
        return (
            self.input_tokens is not None
            or self.output_tokens is not None
            or self.total_tokens is not None
            or self.cache_read_tokens is not None
            or self.cache_write_tokens is not None
            or self.reasoning_tokens is not None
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


def _compact_model_entry(m: UsageMetrics) -> dict[str, Any]:
    """Serialize compact per-model counters for `UsageMetrics.by_model`."""
    entry: dict[str, Any] = {}
    for f in _INT_COUNTER_FIELDS:
        val = getattr(m, f)
        if val is not None:
            entry[f] = val
    for f in _FLOAT_COUNTER_FIELDS:
        val = getattr(m, f)
        if val is not None:
            entry[f] = round(val, 8)
    return entry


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

    raw_map: Mapping[str, Any] = raw if isinstance(raw, Mapping) else {}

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
        "cache_write_input_tokens",
        "cache_creation_input_tokens",
        "cacheCreationInputTokens",
        "total_prompt_cache_creation_tokens",
    )
    if cache_write is None:
        cache_write = _nested_int(raw_map, "input_token_details", "cache_creation")

    reasoning = _first_int(
        raw_map,
        "reasoning_tokens",
        "reasoning_output_tokens",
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
    if resolved_cost is None and str(raw_map.get("currency") or "").strip().upper() == "USD":
        resolved_cost = _first_float(raw_map, "total_price")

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
            by_model[str(model_name)] = _compact_model_entry(m)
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
    """Normalize Gemini CLI `--output-format json` `stats` block into `(usage, api_duration_ms)`.

    Gemini CLI reports candidate tokens and thought tokens separately; we fold `thoughts`
    into `output_tokens` so it matches ProbeBox's contract (`output_tokens` includes reasoning).
    """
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

        tok_map = dict(tokens) if isinstance(tokens, Mapping) else {}
        cand = _first_int(tok_map, "candidates", "output", "output_tokens")
        thoughts = _first_int(tok_map, "thoughts", "reasoning_tokens")
        if cand is not None and thoughts is not None and "candidates" in tok_map:
            tok_map["output_tokens"] = cand + thoughts
            if tok_map.get("total") is None and _first_int(tok_map, "prompt", "input") is not None:
                tok_map["total_tokens"] = (_first_int(tok_map, "prompt", "input") or 0) + cand + thoughts

        m = normalize_usage_dict(
            tok_map,
            source="gemini_stats",
            model=str(model_name),
            llm_requests=reqs,
            cache_is_disjoint=False,
        )
        if m is not None:
            items.append(m)
            by_model[str(model_name)] = _compact_model_entry(m)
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
    """Aggregate multiple usage records while resolving component totals and preserving `by_model`."""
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
    # Resolve each item's effective total before summing so mixed total/component items stay accurate
    resolved_totals = [u.resolved_total_tokens() for u in parsed]
    tot_tok = _sum_opt_int(resolved_totals)
    if tot_tok is None and in_tok is not None and out_tok is not None:
        tot_tok = in_tok + out_tok
    reqs = _sum_opt_int([u.llm_requests for u in parsed])
    cost = _sum_opt_float([u.cost_usd for u in parsed])
    credits = _sum_opt_float([u.provider_credits for u in parsed])

    models: list[str] = []
    sources: list[str] = []
    per_model_buckets: dict[str, list[UsageMetrics]] = {}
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
        if u.by_model:
            for mname, mvals in u.by_model.items():
                sub = UsageMetrics.from_dict(mvals)
                if sub is not None:
                    per_model_buckets.setdefault(mname, []).append(sub)

    merged_by_model: dict[str, dict[str, Any]] | None = None
    if per_model_buckets:
        merged_by_model = {}
        for mname, bucket in per_model_buckets.items():
            agg_m = sum_usages(bucket)
            if agg_m is not None:
                merged_by_model[mname] = _compact_model_entry(agg_m)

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
        by_model=merged_by_model or None,
    )


def diff_optional_int(current: int | None, previous: int | None) -> int | None:
    """Compute per-turn delta from a session-cumulative integer counter (handles counter resets)."""
    if current is None:
        return None
    if previous is None or current < previous:
        return current
    return current - previous


def _has_counter_reset(current: UsageMetrics, previous: UsageMetrics) -> bool:
    for field_name in _RESET_CHECK_FIELDS:
        c_val = getattr(current, field_name)
        p_val = getattr(previous, field_name)
        if c_val is not None and p_val is not None and c_val < p_val:
            return True
    return False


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

    for f in _INT_COUNTER_FIELDS:
        c = getattr(current, f)
        p = getattr(previous, f)
        if f == "llm_requests" and keep_requests:
            delta_vals[f] = c
            base_vals[f] = c if c is not None else p
        elif c is None:
            delta_vals[f] = None
            base_vals[f] = p
        else:
            delta_vals[f] = c - p if p is not None else c
            base_vals[f] = c

    for f in _FLOAT_COUNTER_FIELDS:
        c = getattr(current, f)
        p = getattr(previous, f)
        if c is None:
            delta_vals[f] = None
            base_vals[f] = p
        else:
            delta_vals[f] = round(c - p, 8) if p is not None else round(c, 8)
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
        for key in [k for k in self._usage_baselines if k[0] == session_id]:
            self._usage_baselines.pop(key, None)
        for key in [k for k in self._api_baselines if k[0] == session_id]:
            self._api_baselines.pop(key, None)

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


def summarize_performance(
    outcomes: Iterable[Any],
    *,
    setup_duration_ms: int | None = None,
) -> dict[str, Any]:
    """Aggregate execution latency, turn/tool counts, and token/cost telemetry across scenarios."""
    outcome_list = list(outcomes)
    # Exclude skipped and unstarted (e.g. target setup failed with duration_ms=None) scenarios from timing stats
    executed = [
        o
        for o in outcome_list
        if getattr(o, "status", None) != "SKIPPED" and getattr(o, "duration_ms", None) is not None
    ]
    durations = [int(getattr(o, "duration_ms", 0)) for o in executed]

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
            tot = u.resolved_total_tokens()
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
        round(sum(token_totals_per_scenario) / len(token_totals_per_scenario), 1)
        if token_totals_per_scenario
        else None
    )

    return {
        "setup_duration_ms": setup_duration_ms,
        "timed_scenarios": timed_count,
        "total_duration_ms": sum(durations) if durations else None,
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
