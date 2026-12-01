"""Unified execution speed, token usage, and cost telemetry for ProbeBox.

The implementation is split three ways; this module stays the import path for all of it:
  - `telemetry_usage`: what one usage record looks like, whoever reported it
  - `telemetry_tracker`: what one turn used, from counters that only ever grow
  - `telemetry_stats`: what a whole scan used, and the rows a report shows it in
"""

from __future__ import annotations

from probebox.telemetry_stats import (
    format_duration_ms,
    format_int_or_na,
    percentile_int,
    summarize_performance,
)
from probebox.telemetry_tracker import SessionUsageTracker, diff_optional_int, diff_usage
from probebox.telemetry_usage import (
    TurnMetrics,
    UsageMetrics,
    normalize_claude_model_usage,
    normalize_gemini_stats,
    normalize_usage_dict,
    sum_usages,
)

__all__ = [
    "SessionUsageTracker",
    "TurnMetrics",
    "UsageMetrics",
    "diff_optional_int",
    "diff_usage",
    "format_duration_ms",
    "format_int_or_na",
    "normalize_claude_model_usage",
    "normalize_gemini_stats",
    "normalize_usage_dict",
    "percentile_int",
    "sum_usages",
    "summarize_performance",
]
