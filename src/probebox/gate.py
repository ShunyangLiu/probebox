"""The ``--fail-on`` gate that ``discover`` and ``scan-skill`` share.

A gate answers one question: should this run exit non-zero, and with which code? Exit 1 says a
finding at or above the floor was made. Exit 3 says none was, but part of the input was not
examined, so that is not established. Without a gate there is nothing to tell, and the run exits 0
however much was left out; the report itself still says so.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from probebox.contracts import EXIT_BUDGET_EXCEEDED, EXIT_FINDING, EXIT_OK

LEVELS = ("critical", "high", "medium", "low")  # Most severe first.
_RANK = {level: len(LEVELS) - index for index, level in enumerate(LEVELS)}


def counts_of(findings: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """How many findings there are of each level; a level nothing reached is still named."""
    counts = dict.fromkeys(LEVELS, 0)
    for item in findings:
        level = item.get("severity")
        if level in counts:
            counts[level] += 1
    return counts


def at_or_above(counts: Mapping[str, int], fail_on: str) -> int:
    """How many findings the severity counts hold at ``fail_on`` or above."""
    floor = _RANK[fail_on]
    return sum(count for level, count in counts.items() if _RANK[level] >= floor)


def exit_code(*, fail_on: str = "none", counts: Mapping[str, int] | None = None,
              drift: bool | None = None, incomplete: bool = False) -> int:
    """0 unless a finding is at or above ``fail_on`` or ``drift`` says the run differs from its
    baseline; either makes it 1, as for every other command.

    ``drift`` is None when no drift gate was asked for, and otherwise whether this run differs
    from its baseline. When a gate was asked for and has nothing, a run that left part of its
    input unexamined (``incomplete``) is 3 rather than 0: what was left might have held a finding.
    Without a gate the answer is 0. Display truncation alone is not incompleteness, because every
    finding was still made and counted.
    """
    if drift:
        return EXIT_FINDING
    if fail_on == "none" and drift is None:
        return EXIT_OK
    if fail_on != "none" and at_or_above(counts or {}, fail_on):
        return EXIT_FINDING
    return EXIT_BUDGET_EXCEEDED if incomplete else EXIT_OK
