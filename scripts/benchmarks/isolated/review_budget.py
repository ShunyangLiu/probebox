"""Per-attempt output limits for the three reviews of a normal Codex handoff."""

from __future__ import annotations

from probebox.receipt_turns import is_review_schema as _review_request

_TASK_LIMIT = 1400
_CEILINGS = {"fixed-1400": 1400, "pool-4200": 4200, "pool-6144": 6144}


def route_ceiling(profile: str) -> int:
    """The highest possible limit on a route, even if both early reviews used zero."""
    if not isinstance(profile, str) or profile not in _CEILINGS:
        raise ValueError("Unknown handoff review budget")
    return _CEILINGS[profile]


def _settled(row: dict) -> bool:
    return (
        row["phase"] == "response"
        and row.get("reason") == "ok"
        and row.get("complete") is True
        and row.get("stop_reason") == "completed"
        and row.get("model_state") == "matched"
        and all(
            type(row.get(k)) is int and row[k] >= 0 for k in ("input_tokens", "output_tokens", "total_tokens")
        )
        and row["input_tokens"] + row["output_tokens"] == row["total_tokens"]
        and row["output_tokens"] <= row["output_limit"]
    )


def _review_limit(ceiling: int, reviews: list[dict]) -> int:
    if len(reviews) >= 3:
        raise ValueError("Three handoff reviews already reserved")
    if ceiling == _TASK_LIMIT:
        return ceiling
    if len(reviews) < 2:
        return ceiling // 3
    if not all(_settled(r) for r in reviews):
        raise ValueError("Cannot reallocate unverified review usage")
    return ceiling - sum(r["output_tokens"] for r in reviews)


class ReviewBudget:
    """Run under RequestJournal's reservation lock, before appending the next frame."""

    def __init__(self, profile: str, frames: list[dict]):
        self.ceiling = route_ceiling(profile)
        self.frames = frames

    def __call__(self, data: dict, prior: tuple[dict, ...]) -> int:
        # Rejected rows have no corresponding frame and also end this experiment.
        if any(r["phase"] != "pending" and not _settled(r) for r in prior):
            raise ValueError("Handoff request already failed")
        reviews = [r for r, f in zip(prior, self.frames, strict=True) if f["review_schema"]]
        if not _review_request(data.get("text")):
            return _TASK_LIMIT
        return _review_limit(self.ceiling, reviews)


def _outputs(rows: list[dict]) -> int | None:
    if not rows or any(r["output_tokens"] is None for r in rows):
        return None
    return sum(r["output_tokens"] for r in rows)


def audit_budget(profile: str, frames: list[dict], rows: list[dict]) -> dict:
    """Replay admissions from already audited receipts and their digest-bound observations."""
    ceiling = route_ceiling(profile)
    sent = [r for r in rows if r["phase"] != "rejected"]
    if sent != rows[: len(sent)]:
        raise ValueError("Request forwarded after a local rejection")
    reviews, tasks = [], []
    for row, frame in zip(sent, frames, strict=True):
        review = frame.get("review_schema")
        if type(review) is not bool or "client_output_limit" not in frame:
            raise ValueError("Missing budget observation")
        limit = _review_limit(ceiling, reviews) if review else _TASK_LIMIT
        # Equal milliseconds are valid. Admission and completion share the lock.
        if (
            review
            and ceiling != _TASK_LIMIT
            and len(reviews) == 2
            and any(r["ended_ms"] > row["started_ms"] for r in reviews)
        ):
            raise ValueError("Third review used a future response")
        client = frame["client_output_limit"]
        if client is not None:
            if type(client) is not int or client <= 0:
                raise ValueError("Invalid client output limit")
            limit = min(client, limit)
        if row["output_limit"] != limit:
            raise ValueError("Output limit does not match the registered handoff budget")
        (reviews if review else tasks).append(row)
    return {
        "profile": profile,
        "review_limits": [r["output_limit"] for r in reviews],
        "review_output_tokens": _outputs(reviews),
        "task_output_tokens": _outputs(tasks),
    }
