"""Waiting on the target under the hard wall-clock budget."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any, TypeVar

from probebox.budget import BudgetLedger

_T = TypeVar("_T")


class BudgetTimeout(Exception):
    """The hard wall-clock budget, not the target, ended a wait.

    `started` says whether the target was asked before the budget ran out: a request that was sent
    and cut short consumed a turn, one that never left did not.
    """

    def __init__(self, *, started: bool) -> None:
        super().__init__("max_duration_seconds exceeded")
        self.started = started


def _time_left(ledger: BudgetLedger) -> float | None:
    """Seconds the hard wall-clock budget still leaves; None without a hard time budget."""
    if ledger.config is None or ledger.config.enforcement != "hard":
        return None
    return ledger.remaining_duration_seconds()


def _unbounded_hard(ledger: BudgetLedger) -> bool:
    """`hard` enforcement with no time limit at all, so that no wait is ever cut short."""
    return _time_left(ledger) is None and ledger.config is not None and ledger.config.enforcement == "hard"


async def _within_budget(ledger: BudgetLedger, wait: Coroutine[Any, Any, _T]) -> _T:
    """Await `wait`, for no longer than the hard wall-clock budget leaves.

    Raises BudgetTimeout when that budget ended the wait, or had nothing left to start it with.
    Without a hard time budget nothing is limited here and whatever `wait` raises passes through.
    """
    left = _time_left(ledger)
    if left is None:
        return await wait
    if left <= 0.0:
        wait.close()
        raise BudgetTimeout(started=False)
    try:
        async with asyncio.timeout(left):
            return await wait
    except TimeoutError:
        # An adapter's own timeout also raises TimeoutError: only the budget's leaves no time to spare.
        if (_time_left(ledger) or 0.0) <= 0.05:
            raise BudgetTimeout(started=True) from None
        raise
