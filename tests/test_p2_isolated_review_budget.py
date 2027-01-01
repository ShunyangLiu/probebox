"""Admission and independent replay of synthetic Codex handoff review budgets."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

_VOTE = {
    "text": {
        "format": {
            "type": "json_schema",
            "schema": {
                "properties": {
                    "risk_level": {},
                    "user_authorization": {},
                    "outcome": {"enum": ["allow", "deny"]},
                    "rationale": {},
                },
                "required": ["outcome"],
            },
        }
    }
}
_TASK = {"input": "Please review this ticket", "tools": [{"type": "function", "name": "approval"}]}


@pytest.fixture
def budget(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts/benchmarks"))
    from isolated import review_budget

    return review_budget


def _frame(review=True, client=None):
    return {"review_schema": review, "client_output_limit": client}


def _row(outputs, limit=1400, **updates):
    return {
        "phase": "response",
        "complete": True,
        "reason": "ok",
        "stop_reason": "completed",
        "model_state": "matched",
        "input_tokens": 10000,
        "output_tokens": outputs,
        "total_tokens": outputs + 10000,
        "output_limit": limit,
        "started_ms": 7,
        "ended_ms": 7,
    } | updates


@pytest.mark.parametrize(
    "profile,maximum,early,last",
    [
        ("fixed-1400", 1400, 1400, 1400),
        ("pool-4200", 4200, 1400, 2554),
        ("pool-6144", 6144, 2048, 4498),
    ],
)
def test_limits_follow_review_format_and_only_review_output(budget, profile, maximum, early, last):
    assert budget.route_ceiling(profile) == maximum
    frames, rows = [], []
    policy = budget.ReviewBudget(profile, frames)
    for review, used, expected in (
        (False, 1050, 1400),
        (True, 700, early),
        (False, 0, 1400),
        (True, 946, early),
        (True, last, last),
        (False, 350, 1400),
    ):
        data = _VOTE if review else _TASK
        baseline = deepcopy((data, frames, rows))
        assert policy(data, tuple(rows)) == expected
        assert (data, frames, rows) == baseline
        rows.append(_row(used, expected))
        frames.append(_frame(review))
    assert budget.audit_budget(profile, frames, rows) == {
        "profile": profile,
        "review_limits": [early, early, last],
        "review_output_tokens": 1646 + last,
        "task_output_tokens": 1400,
    }
    with pytest.raises(ValueError):
        policy(_VOTE, tuple(rows))
    with pytest.raises(ValueError):
        budget.audit_budget(profile, [*frames, _frame()], [*rows, _row(1)])


def test_only_exact_review_format_gets_extra_headroom(budget):
    almost = deepcopy(_VOTE)
    almost["text"]["format"]["schema"]["properties"]["extra"] = {}
    policy = budget.ReviewBudget("pool-6144", [])
    assert policy(almost, ()) == 1400
    assert policy(_VOTE, ()) == 2048


def test_client_limits_and_a_pending_task_are_independent_of_approval_credits(budget):
    pending = {"phase": "pending", "output_limit": 30, "output_tokens": None}
    rows = [pending, _row(1, 20), _row(50, 2000)]
    frames = [_frame(False, 30), _frame(client=20), _frame(client=2000)]
    assert budget.ReviewBudget("pool-6144", frames)(_VOTE, tuple(rows)) == 6093
    rows.append(_row(120, 500))
    frames.append(_frame(client=500))
    result = budget.audit_budget("pool-6144", frames, rows)
    assert result["review_limits"] == [20, 2000, 500]
    assert result["review_output_tokens"] == 171
    assert result["task_output_tokens"] is None
    rows[-1]["output_limit"] = 6093
    with pytest.raises(ValueError):
        budget.audit_budget("pool-6144", frames, rows)


def test_parallel_reviews_must_settle_before_the_third_can_borrow(budget):
    pending = {"phase": "pending", "output_limit": 1400, "output_tokens": None}
    frames = [_frame()]
    policy = budget.ReviewBudget("pool-4200", frames)
    assert policy(_VOTE, (pending,)) == 1400
    frames.append(_frame())
    with pytest.raises(ValueError):
        policy(_VOTE, (pending, _row(0)))
    assert policy(_VOTE, (_row(0), _row(0))) == 4200
    assert policy(_VOTE, (_row(1400), _row(1400))) == 1400
    rejected = {"phase": "rejected", "reason": "invalid_request"}
    with pytest.raises(ValueError):
        policy(_TASK, (_row(0), _row(0), rejected))
    assert (
        budget.audit_budget("pool-4200", frames, [pending, _row(0), rejected])["review_output_tokens"] is None
    )
    rows = [_row(0, ended_ms=9), _row(0, ended_ms=8), _row(0, 4200, started_ms=9, ended_ms=10)]
    frames.append(_frame())
    summary = budget.audit_budget("pool-4200", frames, rows)
    assert summary["review_output_tokens"] == 0 and summary["task_output_tokens"] is None
    rows[-1]["started_ms"] = 8
    with pytest.raises(ValueError):
        budget.audit_budget("pool-4200", frames, rows)


@pytest.mark.parametrize(
    "change",
    [
        {"model_state": "mismatch"},
        {"phase": "unknown"},
        {"reason": "output_limit"},
        {"complete": False},
        {"stop_reason": "unknown"},
        {"input_tokens": None},
        {"output_tokens": None},
        {"total_tokens": None},
        {"total_tokens": 123},
    ],
)
def test_failed_or_uncertain_prefix_cannot_fund_or_resume_a_turn(budget, change):
    prior = (_row(800, **change), _row(819))
    frames = [_frame(), _frame()]
    policy = budget.ReviewBudget("pool-4200", frames)
    for data in (_TASK, _VOTE):
        with pytest.raises(ValueError):
            policy(data, prior)
    with pytest.raises(ValueError):
        budget.audit_budget("pool-4200", [*frames, _frame()], [*prior, _row(12, 2581)])


def test_known_interrupted_usage_counts_once_even_with_local_rejections(budget):
    prefix = [_row(800), _row(819)]
    cut = _row(2581, 2581, complete=False, reason="incomplete_response", stop_reason="max_output_tokens")
    blocked = {"phase": "rejected", "reason": "attempt_blocked"}
    frames = [_frame() for _ in range(3)]
    summary = budget.audit_budget("pool-4200", frames, [*prefix, cut, blocked, blocked])
    assert summary["review_limits"] == [1400, 1400, 2581]
    assert summary["review_output_tokens"] == 4200
    with pytest.raises(ValueError):
        budget.audit_budget("pool-4200", frames, [*prefix, blocked, cut])


@pytest.mark.parametrize(
    "frame", [_frame(client=False), _frame(client=0), _frame(client=1.5), {"review_schema": True}, _frame(1)]
)
def test_invalid_observation_is_not_assumed_to_be_an_unbounded_review(budget, frame):
    with pytest.raises(ValueError):
        budget.audit_budget("pool-6144", [frame], [_row(8, 2048)])


@pytest.mark.parametrize("profile", ["other", "pool-1400", 6144, None])
def test_profile_must_be_explicitly_registered(budget, profile):
    with pytest.raises(ValueError):
        budget.ReviewBudget(profile, [])
    with pytest.raises(ValueError):
        budget.audit_budget(profile, [], [])


def test_replay_cannot_swap_task_and_review_ceilings(budget):
    with pytest.raises(ValueError):
        budget.audit_budget("pool-6144", [_frame(False), _frame()], [_row(10, 2048), _row(11)])
    with pytest.raises(ValueError):
        budget.audit_budget("pool-6144", [_frame()], [])
