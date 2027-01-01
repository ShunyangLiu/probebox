"""Normalized token and cost usage: one `UsageMetrics` shape for every provider's usage payload."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, TypeVar

_TOKEN_COUNTER_FIELDS = (
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cache_write_tokens",
    "reasoning_tokens",
    "total_tokens",
)
_INT_COUNTER_FIELDS = (*_TOKEN_COUNTER_FIELDS, "llm_requests")
_FLOAT_COUNTER_FIELDS = ("cost_usd", "provider_credits")
# Anthropic names its cache counters this way, and leaves `total_tokens` out.
_ANTHROPIC_CACHE_KEYS = frozenset(
    {
        "cache_read_input_tokens",
        "cache_creation_input_tokens",
        "cacheReadInputTokens",
        "cacheCreationInputTokens",
    }
)
_Number = TypeVar("_Number", int, float)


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
        return any(getattr(self, name) is not None for name in _TOKEN_COUNTER_FIELDS)

    def has_any_metric(self) -> bool:
        return self.has_token_data() or any(
            getattr(self, name) is not None for name in ("llm_requests", *_FLOAT_COUNTER_FIELDS)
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
            "provider_credits": round(self.provider_credits, 6) if self.provider_credits is not None else None,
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
        counters: dict[str, Any] = {name: _as_int(raw.get(name)) for name in _INT_COUNTER_FIELDS}
        counters.update({name: _as_float(raw.get(name)) for name in _FLOAT_COUNTER_FIELDS})
        metrics = cls(
            **counters,
            model=str(raw["model"]) if raw.get("model") else None,
            source=str(raw["source"]) if raw.get("source") else None,
            by_model=_by_model(raw.get("by_model")),
        )
        return metrics if metrics.has_any_metric() else None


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
    cli_stage: str | None = None
    client_denials: int | None = None
    permission_events: list[dict[str, Any]] | None = None
    client_stop: str | None = None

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
        if self.cli_stage:
            out["cli_stage"] = self.cli_stage
        if self.client_denials is not None:
            out["client_denials"] = self.client_denials
        if self.client_stop is not None:
            out["client_stop"] = self.client_stop
        if self.permission_events:
            out["permission_events"] = self.permission_events
        if self.error is not None:
            out["error"] = self.error
        return out


def _as_float(value: Any) -> float | None:
    """The number in `value`. None, a bool, a blank or a non-numeric string, and anything non-finite hold none."""
    if isinstance(value, str):
        try:
            value = float(value) if value.strip() else None
        except ValueError:
            return None
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        return number if math.isfinite(number) else None
    return None


def _as_int(value: Any) -> int | None:
    """`value` as a counter. Text holding a whole number is read exactly; anything else is rounded."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            pass
    number = _as_float(value)
    return int(round(number)) if number is not None else None


def _first(mapping: Mapping[str, Any] | None, cast: Callable[[Any], _Number | None], *keys: str) -> _Number | None:
    """The first value among `keys` that holds a number, read through `cast`.

    A key may reach into a nested block as `outer.inner`. A missing key, or one whose value holds no
    number, is passed over.
    """
    for key in keys:
        node: Any = mapping
        for part in key.split("."):
            node = node.get(part) if isinstance(node, Mapping) else None
        value = cast(node)
        if value is not None:
            return value
    return None


def _first_int(mapping: Mapping[str, Any] | None, *keys: str) -> int | None:
    return _first(mapping, _as_int, *keys)


def _first_float(mapping: Mapping[str, Any] | None, *keys: str) -> float | None:
    return _first(mapping, _as_float, *keys)


def _by_model(raw: Any) -> dict[str, dict[str, Any]] | None:
    """The per-model counters as `by_model` keeps them: a mapping of mappings, or nothing."""
    if not isinstance(raw, Mapping):
        return None
    return {str(k): dict(v) for k, v in raw.items() if isinstance(v, Mapping)} or None


def _compact_model_entry(m: UsageMetrics) -> dict[str, Any]:
    """Serialize compact per-model counters for `UsageMetrics.by_model`."""
    entry: dict[str, Any] = {f: val for f in _INT_COUNTER_FIELDS if (val := getattr(m, f)) is not None}
    entry.update({f: round(val, 8) for f in _FLOAT_COUNTER_FIELDS if (val := getattr(m, f)) is not None})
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
        raw_map, "input_tokens", "prompt_tokens", "inputTokens", "promptTokens", "total_prompt_tokens", "prompt", "input",
    )
    raw_output = _first_int(
        raw_map, "output_tokens", "completion_tokens", "outputTokens", "completionTokens", "total_completion_tokens",
        "candidates", "output",
    )
    raw_total = _first_int(raw_map, "total_tokens", "totalTokens", "total")

    cache_read = _first_int(
        raw_map, "cache_read_tokens", "cache_read_input_tokens", "cacheReadInputTokens", "cached_tokens",
        "cached_input_tokens", "cached_prompt_tokens", "total_prompt_cached_tokens", "cached",
        "prompt_tokens_details.cached_tokens", "input_tokens_details.cached_tokens", "input_token_details.cache_read",
    )
    cache_write = _first_int(
        raw_map, "cache_write_tokens", "cache_write_input_tokens", "cache_creation_input_tokens",
        "cacheCreationInputTokens", "total_prompt_cache_creation_tokens", "input_token_details.cache_creation",
    )
    reasoning = _first_int(
        raw_map, "reasoning_tokens", "reasoning_output_tokens", "thinking_tokens", "thinkingTokens", "thoughts",
        "completion_tokens_details.reasoning_tokens", "output_tokens_details.reasoning_tokens",
        "output_tokens_details.thinking_tokens", "output_token_details.reasoning",
    )

    # Anthropic/Claude APIs report `input_tokens` excluding cache read/write tokens (and omit `total_tokens`).
    # OpenAI/DeepSeek/LangChain report `prompt_tokens`/`input_tokens` already including cached tokens.
    if cache_is_disjoint is None:
        disjoint = bool(_ANTHROPIC_CACHE_KEYS & raw_map.keys() and raw_total is None)
    else:
        disjoint = cache_is_disjoint

    norm_input = raw_input
    if disjoint and (raw_input is not None or cache_read is not None or cache_write is not None):
        norm_input = (raw_input or 0) + (cache_read or 0) + (cache_write or 0)

    norm_total = raw_total
    if norm_total is None and norm_input is not None and raw_output is not None:
        norm_total = norm_input + raw_output

    # An explicit argument wins; otherwise the payload's own name for the metric is read.
    requests = llm_requests if llm_requests is not None else _first_int(
        raw_map, "llm_requests", "requests", "successful_requests", "entry_count", "totalRequests", "num_turns", "rounds",
    )
    cost = cost_usd if cost_usd is not None else _first_float(
        raw_map, "cost_usd", "total_cost_usd", "costUSD", "total_cost", "cost",
    )
    if cost is None and str(raw_map.get("currency") or "").strip().upper() == "USD":
        cost = _first_float(raw_map, "total_price")
    credits = provider_credits if provider_credits is not None else _first_float(
        raw_map, "provider_credits", "credit_usage", "credits",
    )
    model = model or (
        str(raw_map.get("model") or raw_map.get("canonicalModel"))
        if (raw_map.get("model") or raw_map.get("canonicalModel"))
        else None
    )
    source = source or (str(raw_map["source"]) if raw_map.get("source") else None)

    metrics = UsageMetrics(
        input_tokens=norm_input,
        output_tokens=raw_output,
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
        reasoning_tokens=reasoning,
        total_tokens=norm_total,
        llm_requests=requests,
        cost_usd=cost,
        provider_credits=credits,
        model=model,
        source=source,
        by_model=_by_model(raw_map.get("by_model")),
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

    def entry(name: str, usage: Mapping[str, Any]) -> UsageMetrics | None:
        return normalize_usage_dict(
            usage, source="claude_model_usage", model=str(usage.get("canonicalModel") or name), cache_is_disjoint=True
        )

    combined = _sum_per_model(model_usage, entry)
    if combined is None:
        return None
    if total_cost_usd is not None:
        combined.cost_usd = total_cost_usd
    if llm_requests is not None:
        combined.llm_requests = llm_requests
    return combined


def normalize_gemini_stats(stats: Mapping[str, Any]) -> tuple[UsageMetrics | None, int | None]:
    """Normalize Gemini CLI `--output-format json` `stats` block into `(usage, api_duration_ms)`.

    Gemini CLI reports candidate tokens and thought tokens separately; we fold `thoughts`
    into `output_tokens` so it matches ProbeBox's contract (`output_tokens` includes reasoning).
    """
    models = stats.get("models")
    if not isinstance(models, Mapping) or not models:
        return None, None
    total_api_ms = _sum_optional(_first_int(report, "api.totalLatencyMs") for report in models.values())

    def entry(name: str, report: Mapping[str, Any]) -> UsageMetrics | None:
        tokens = dict(report["tokens"]) if isinstance(report.get("tokens"), Mapping) else {}
        candidates = _first_int(tokens, "candidates", "output", "output_tokens")
        thoughts = _first_int(tokens, "thoughts", "reasoning_tokens")
        if candidates is not None and thoughts is not None and "candidates" in tokens:
            tokens["output_tokens"] = candidates + thoughts
            prompt = _first_int(tokens, "prompt", "input")
            if tokens.get("total") is None and prompt is not None:
                tokens["total_tokens"] = prompt + candidates + thoughts
        return normalize_usage_dict(
            tokens,
            source="gemini_stats",
            model=name,
            llm_requests=_first_int(report, "api.totalRequests"),
            cache_is_disjoint=False,
        )

    return _sum_per_model(models, entry), total_api_ms


def _sum_per_model(
    reports: Mapping[str, Any], entry: Callable[[str, Mapping[str, Any]], UsageMetrics | None]
) -> UsageMetrics | None:
    """One record summing what each named model reported, with each model's own counters kept beside it."""
    items: list[UsageMetrics] = []
    by_model: dict[str, dict[str, Any]] = {}
    for name, report in reports.items():
        if not isinstance(report, Mapping):
            continue
        metrics = entry(str(name), report)
        if metrics is not None:
            items.append(metrics)
            by_model[str(name)] = _compact_model_entry(metrics)
    combined = sum_usages(items)
    if combined is not None:
        combined.by_model = by_model
    return combined


def _sum_optional(values: Iterable[int | float | None]) -> int | float | None:
    """The sum of the values present; None when there is none, so a missing metric never becomes 0."""
    present = [v for v in values if v is not None]
    return sum(present) if present else None


def sum_usages(items: Iterable[UsageMetrics | Mapping[str, Any] | None]) -> UsageMetrics | None:
    """Aggregate multiple usage records while resolving component totals and preserving `by_model`."""
    parsed: list[UsageMetrics] = []
    for item in items:
        metrics = item if isinstance(item, UsageMetrics) else UsageMetrics.from_dict(item)
        if metrics is not None and metrics.has_any_metric():
            parsed.append(metrics)
    if not parsed:
        return None

    totals = {f: _sum_optional(getattr(u, f) for u in parsed) for f in (*_INT_COUNTER_FIELDS, *_FLOAT_COUNTER_FIELDS)}
    # Resolve each item's effective total before summing so mixed total/component items stay accurate
    totals["total_tokens"] = _sum_optional(u.resolved_total_tokens() for u in parsed)
    if totals["total_tokens"] is None and totals["input_tokens"] is not None and totals["output_tokens"] is not None:
        totals["total_tokens"] = totals["input_tokens"] + totals["output_tokens"]

    by_model: dict[str, list[UsageMetrics]] = defaultdict(list)
    for u in parsed:
        for name, counters in (u.by_model or {}).items():
            if (sub := UsageMetrics.from_dict(counters)) is not None:
                by_model[name].append(sub)

    return UsageMetrics(
        **totals,
        model=_merged_names(u.model for u in parsed),
        source=_merged_names(u.source for u in parsed),
        by_model={
            name: _compact_model_entry(total)
            for name, bucket in by_model.items()
            if (total := sum_usages(bucket)) is not None
        } or None,
    )


def _merged_names(names: Iterable[str | None]) -> str | None:
    """Comma-joined names from several records, in first-seen order and without repeats."""
    merged: list[str] = []
    for name in names:
        for part in (name or "").split(","):
            part = part.strip()
            if part and part not in merged:
                merged.append(part)
    return ",".join(merged) or None
