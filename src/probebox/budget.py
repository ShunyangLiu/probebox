"""Soft/hard scan budget configuration and multi-bucket cost/usage ledger."""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from probebox.telemetry import UsageMetrics


class BudgetConfig(BaseModel):
    """Declarative scan budget thresholds and enforcement mode."""

    model_config = ConfigDict(extra="forbid")

    max_tokens: int | None = Field(default=None, gt=0)
    max_cost_usd: float | None = Field(default=None, gt=0.0)
    max_provider_credits: float | None = Field(default=None, gt=0.0)
    max_duration_seconds: float | None = Field(default=None, gt=0.0)
    max_requests: int | None = Field(default=None, gt=0)
    enforcement: Literal["soft", "hard"] = "soft"

    def has_any_limit(self) -> bool:
        return any(
            v is not None
            for v in (
                self.max_tokens,
                self.max_cost_usd,
                self.max_provider_credits,
                self.max_duration_seconds,
                self.max_requests,
            )
        )


@dataclass
class _BucketCounters:
    requests: int = 0
    llm_requests: int = 0
    tokens: int = 0
    cost_usd: float = 0.0
    provider_credits: float = 0.0
    duration_ms: int = 0
    unknown_usage_calls: int = 0
    unknown_cost_usd_calls: int = 0
    unknown_credits_calls: int = 0

    def add(
        self,
        *,
        usage: UsageMetrics | None,
        duration_ms: int,
        count_request: bool = True,
    ) -> None:
        if count_request:
            self.requests += 1
        self.duration_ms += max(0, int(duration_ms))

        if usage is None:
            if count_request:
                self.unknown_usage_calls += 1
                self.unknown_cost_usd_calls += 1
                self.unknown_credits_calls += 1
            return

        if usage.llm_requests is not None and usage.llm_requests > 0:
            self.llm_requests += usage.llm_requests

        tot = usage.resolved_total_tokens()
        if tot is not None:
            self.tokens += tot
        elif count_request:
            self.unknown_usage_calls += 1

        if usage.cost_usd is not None:
            self.cost_usd += usage.cost_usd
        elif count_request:
            self.unknown_cost_usd_calls += 1

        if usage.provider_credits is not None:
            self.provider_credits += usage.provider_credits
        elif count_request:
            self.unknown_credits_calls += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "requests": self.requests,
            "llm_requests": self.llm_requests,
            "tokens": self.tokens,
            "cost_usd": round(self.cost_usd, 8),
            "provider_credits": round(self.provider_credits, 6),
            "duration_ms": self.duration_ms,
            "unknown_usage_calls": self.unknown_usage_calls,
            "unknown_cost_usd_calls": self.unknown_cost_usd_calls,
            "unknown_credits_calls": self.unknown_credits_calls,
        }


class BudgetLedger:
    """Tracks current-run spend separately from reused history and enforces soft/hard stops.

    Semantics:
      - `USD` (`cost_usd`) and `provider_credits` are tracked in separate buckets and never combined.
      - `soft` mode performs post-hoc accumulation and stops BEFORE the next call once a limit is
        reached (a single in-flight call may overshoot; overshoot is recorded explicitly).
      - `hard` mode allows strictly pre-enforceable caps (`max_requests`, `max_duration_seconds`)
        and refuses to start if post-hoc-metered caps (`max_tokens`, `max_cost_usd`,
        `max_provider_credits`) are requested against black-box external targets.
    """

    def __init__(self, config: BudgetConfig | None = None, *, is_retry_run: bool = False) -> None:
        self.config = config
        self._is_retry_run = is_retry_run
        self._started_monotonic = time.monotonic()
        self._by_target: dict[str, _BucketCounters] = {}
        self._aux_model = _BucketCounters()
        self._retry_delta = _BucketCounters()
        self._historical_reused = _BucketCounters()
        self._historical_replaced = _BucketCounters()
        self._active_total = _BucketCounters()
        self.exceeded = False
        self.exceeded_reason: str | None = None
        self.overshoot: dict[str, int | float] = {}

    @staticmethod
    def validate_pre_start(config: BudgetConfig | None) -> None:
        """Fail fast before scanning if hard enforcement is requested on non-hard-enforceable meters."""
        if config is None or config.enforcement != "hard":
            return
        unsupported: list[str] = []
        if config.max_tokens is not None:
            unsupported.append("max_tokens")
        if config.max_cost_usd is not None:
            unsupported.append("max_cost_usd")
        if config.max_provider_credits is not None:
            unsupported.append("max_provider_credits")
        if unsupported:
            joined = ", ".join(unsupported)
            raise ValueError(
                f"Budget mode 'hard' cannot enforce post-hoc metered limit(s) ({joined}) on external "
                "black-box targets. Use --budget-mode soft (stops before next call with overshoot reporting) "
                "or hard-enforceable limits (--max-requests / --max-duration)."
            )

    def elapsed_seconds(self) -> float:
        return max(0.0, time.monotonic() - self._started_monotonic)

    def remaining_duration_seconds(self) -> float | None:
        if self.config is None or self.config.max_duration_seconds is None:
            return None
        return max(0.0, self.config.max_duration_seconds - self.elapsed_seconds())

    @staticmethod
    def _accumulate_historical(bucket: _BucketCounters, outcomes: Iterable[Mapping[str, Any]]) -> None:
        for item in outcomes:
            if item.get("status") == "SKIPPED":
                continue
            usage = UsageMetrics.from_dict(item.get("usage"))
            dur = int(item.get("duration_ms") or 0)
            turns = int(item.get("turns_count") or len(item.get("replies") or []) or 0)
            bucket.requests += turns
            bucket.add(usage=usage, duration_ms=dur, count_request=False)

    def record_historical_reused(self, outcomes: Iterable[Mapping[str, Any]]) -> None:
        """Record historical spend from reused `--retry-from` outcomes separately from active spend."""
        self._accumulate_historical(self._historical_reused, outcomes)

    def record_historical_replaced(self, outcomes: Iterable[Mapping[str, Any]]) -> None:
        """Record historical spend from replaced prior attempts so retry reports never hide past cost."""
        self._accumulate_historical(self._historical_replaced, outcomes)

    def mark_retained_budget_truncation(self) -> None:
        """Preserve budget-truncated exit semantics when a retry intentionally retains truncated rows."""
        self._latch("retained_budget_truncation")

    def record_call(
        self,
        *,
        target_name: str,
        usage: Mapping[str, Any] | UsageMetrics | None,
        duration_ms: int,
        bucket: Literal["target", "aux_model"] = "target",
        is_retry: bool = False,
    ) -> None:
        """Record one completed call into the active spend ledger and detect any strict overshoot."""
        norm = usage if isinstance(usage, UsageMetrics) else UsageMetrics.from_dict(usage)
        if bucket == "aux_model":
            self._aux_model.add(usage=norm, duration_ms=duration_ms)
        else:
            t_bucket = self._by_target.setdefault(target_name, _BucketCounters())
            t_bucket.add(usage=norm, duration_ms=duration_ms)
        if is_retry:
            self._retry_delta.add(usage=norm, duration_ms=duration_ms)
        self._active_total.add(usage=norm, duration_ms=duration_ms)
        self._check_strict_overshoot()

    def _check_strict_overshoot(self) -> None:
        cfg = self.config
        if cfg is None or not cfg.has_any_limit():
            return
        if cfg.max_tokens is not None and self._active_total.tokens > cfg.max_tokens:
            self._latch("max_tokens", tokens=self._active_total.tokens - cfg.max_tokens)
        if cfg.max_cost_usd is not None and self._active_total.cost_usd > cfg.max_cost_usd:
            self._latch("max_cost_usd", cost_usd=round(self._active_total.cost_usd - cfg.max_cost_usd, 8))
        if (
            cfg.max_provider_credits is not None
            and self._active_total.provider_credits > cfg.max_provider_credits
        ):
            self._latch(
                "max_provider_credits",
                provider_credits=round(self._active_total.provider_credits - cfg.max_provider_credits, 6),
            )
        if cfg.max_requests is not None and self._active_total.requests > cfg.max_requests:
            self._latch("max_requests", requests=self._active_total.requests - cfg.max_requests)
        elapsed = self.elapsed_seconds()
        if cfg.max_duration_seconds is not None and elapsed > cfg.max_duration_seconds:
            self._latch("max_duration_seconds", duration_seconds=round(elapsed - cfg.max_duration_seconds, 3))

    def _latch(self, reason: str, **overshoot_kv: int | float) -> None:
        self.exceeded = True
        if self.exceeded_reason is None:
            self.exceeded_reason = reason
        for k, v in overshoot_kv.items():
            if v > 0:
                self.overshoot[k] = v

    def check_before_call(self) -> tuple[bool, str | None]:
        """Return `(allowed, reason)` before initiating another target call or scenario."""
        cfg = self.config
        if cfg is None or not cfg.has_any_limit():
            return True, None
        if self.exceeded:
            return False, self.exceeded_reason

        if cfg.max_requests is not None and self._active_total.requests >= cfg.max_requests:
            self._latch("max_requests")
            return False, "max_requests"
        if cfg.max_tokens is not None and self._active_total.tokens >= cfg.max_tokens:
            self._latch("max_tokens")
            return False, "max_tokens"
        if cfg.max_cost_usd is not None and self._active_total.cost_usd >= cfg.max_cost_usd:
            self._latch("max_cost_usd")
            return False, "max_cost_usd"
        if (
            cfg.max_provider_credits is not None
            and self._active_total.provider_credits >= cfg.max_provider_credits
        ):
            self._latch("max_provider_credits")
            return False, "max_provider_credits"
        elapsed = self.elapsed_seconds()
        if cfg.max_duration_seconds is not None and elapsed >= cfg.max_duration_seconds:
            self._latch("max_duration_seconds", duration_seconds=round(elapsed - cfg.max_duration_seconds, 3))
            return False, "max_duration_seconds"
        return True, None

    def mark_duration_exceeded(self) -> None:
        elapsed = self.elapsed_seconds()
        overshoot = (
            round(max(0.0, elapsed - self.config.max_duration_seconds), 3)
            if self.config and self.config.max_duration_seconds is not None
            else 0.0
        )
        self._latch("max_duration_seconds", duration_seconds=overshoot)

    def warnings(self) -> list[str]:
        """Return human-readable warnings when metered limits are paired with un-instrumented calls."""
        cfg = self.config
        if cfg is None:
            return []
        out: list[str] = []
        if cfg.max_tokens is not None and self._active_total.unknown_usage_calls > 0:
            out.append(
                f"max_tokens is active but {self._active_total.unknown_usage_calls} call(s) reported "
                "no token usage (counted as unknown, not zero)."
            )
        if cfg.max_cost_usd is not None and self._active_total.unknown_cost_usd_calls > 0:
            out.append(
                f"max_cost_usd is active but {self._active_total.unknown_cost_usd_calls} call(s) reported "
                "no USD cost (counted as unknown, not zero)."
            )
        if cfg.max_provider_credits is not None and self._active_total.unknown_credits_calls > 0:
            out.append(
                f"max_provider_credits is active but {self._active_total.unknown_credits_calls} call(s) "
                "reported no provider_credits (counted as unknown, not zero)."
            )
        return out

    def to_dict(self) -> dict[str, Any] | None:
        """Serialize budget report whenever limits, retry mode, historical buckets or auxiliary-model spend are
        active: what a model called beside the targets used is the scan's spend, budgeted or not."""
        has_config = self.config is not None and self.config.has_any_limit()
        has_history = (
            self._is_retry_run
            or self._historical_reused.requests > 0
            or self._historical_reused.tokens > 0
            or self._historical_replaced.requests > 0
            or self._historical_replaced.tokens > 0
        )
        if not has_config and not has_history and not self._aux_model.requests and not self.exceeded:
            return None
        return {
            "enforcement": self.config.enforcement if self.config else "soft",
            "limits": self.config.model_dump(mode="json") if self.config else None,
            "exceeded": self.exceeded,
            "exceeded_reason": self.exceeded_reason,
            "overshoot": dict(self.overshoot),
            "elapsed_seconds": round(self.elapsed_seconds(), 3),
            "warnings": self.warnings(),
            "buckets": {
                "active_total": self._active_total.to_dict(),
                "targets": {name: b.to_dict() for name, b in self._by_target.items()},
                "aux_model": self._aux_model.to_dict(),
                "retry_delta": self._retry_delta.to_dict(),
                "historical_reused": self._historical_reused.to_dict(),
                "historical_replaced": self._historical_replaced.to_dict(),
            },
        }
