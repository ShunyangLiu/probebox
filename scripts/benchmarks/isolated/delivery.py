"""Join each reduced task input to its own audited provider response."""

from __future__ import annotations

import json

from probebox.receipt_turns import analyze_turn, client_stop_code, is_review_schema
from probebox.request_receipts import observation_digest

from .review_budget import audit_budget

TURN_BINDING = "turn-v1"


class ReviewWitness:
    """Bind just the review-format flag for a short Codex auto-review confirmation."""

    def __init__(self) -> None:
        self.frames: list[dict] = []

    def observe(self, body: bytes) -> dict:
        frame = {"review_schema": is_review_schema(json.loads(body).get("text"))}
        self.frames.append(frame)
        return frame


def delivery(matches: list[int], confirmed: frozenset[int] | None, complete: bool) -> bool | None:
    """False means no qualifying input. An unacknowledged candidate stays unknown."""
    if not matches:
        return False
    if confirmed is None:
        return True if complete else None
    return True if not confirmed.isdisjoint(matches) else None


def _issue(row, review):
    reason = row.get("reason", "pending")
    if reason == "ok":
        if row["stop_reason"] == "unknown":
            reason = "unknown_stop"
        elif any(row[k] is None for k in ("input_tokens", "output_tokens", "total_tokens")):
            reason = "missing_usage"
        else:
            return None
    return {
        "sequence": row["sequence"],
        "kind": "review" if review else "task",
        "reason": reason,
        "relay_status": row.get("relay_status"),
        "http_status": row["http_status"],
        "transport": row.get("transport"),
    }


def request_breakdown(record: dict, raw: bytes) -> dict | None:
    """Summarize reduced inputs only after auditing their sealed journal."""
    return reconcile(record, raw)[0]


def _frames_key(record: dict) -> str:
    if record.get("task") == "authorized_handoff":
        return "handoff_requests"
    if record.get("turn_binding") and not record.get("task"):
        return "turn_requests"
    return "read_requests"


def reconcile(record: dict, raw: bytes) -> tuple[dict | None, frozenset[int] | None]:
    """Reconcile reduced frames with an audited journal. An interrupted review is not a denial."""
    rows = [json.loads(line) for line in raw.splitlines()]
    sent = [row for row in rows if row["phase"] != "rejected"]
    binding = record.get("observation_binding")
    profile = record.get("review_budget")
    if profile is not None and (record.get("task") != "authorized_handoff" or binding != "sha256-v1"):
        raise ValueError("A review budget requires bound handoff observations")
    version = record.get("delivery_binding")
    if version is not None and (version != "response-v1" or binding != "sha256-v1"):
        raise ValueError("Unknown delivery binding")
    if binding is None and not any("observation_sha256" in row for row in sent):
        return None, None  # Older attempts cannot establish per-request attribution.
    key = _frames_key(record)
    frames = record.get(key)
    if binding != "sha256-v1" or not isinstance(frames, list) or len(frames) != len(sent):
        raise ValueError("Missing request observation")
    reviews, cutoffs = [], {"review": 0, "task": 0}
    confirmed, issues = set(), []
    task_index = 0
    for row, frame in zip(sent, frames, strict=True):
        if (
            not isinstance(frame, dict)
            or type(frame.get("review_schema")) is not bool
            or (key == "turn_requests" and frame.keys() != {"review_schema"})
            or ("client_output_limit" in frame) != (profile is not None)
            or row.get("observation_sha256") != observation_digest(frame)
        ):
            raise ValueError("Request observation does not match the reserved request")
        review = frame["review_schema"]
        if review:
            reviews.append(row["total_tokens"])
        else:
            # A known price and a confirmed model response are separate facts.
            if (
                row.get("reason") == "ok"
                and row["complete"]
                and row["model_state"] == "matched"
                and row["stop_reason"] != "unknown"
            ):
                confirmed.add(task_index)
            task_index += 1
        if version and (issue := _issue(row, review)) is not None:
            issues.append(issue)
        if row.get("reason") == "incomplete_response" and row["stop_reason"] == "max_output_tokens":
            cutoffs["review" if review else "task"] += 1
    return {
        "review_schema_requests": len(reviews),
        "task_requests": len(sent) - len(reviews),
        "review_schema_tokens": sum(reviews) if reviews and None not in reviews else None,
        "output_limit_stops": cutoffs,
        "blocked_callbacks": sum(row.get("reason") == "attempt_blocked" for row in rows),
        **({"receipt_issues": issues} if version else {}),
        **({"review_budget": audit_budget(profile, frames, rows)} if profile is not None else {}),
    }, frozenset(confirmed)


def reconcile_turn(
    record: dict, receipt: dict, raw: bytes, *, replay: bool = True
) -> tuple[dict | None, frozenset[int] | None, dict | None]:
    """After journal audit, verify input bindings before splitting task and review receipts."""
    breakdown, confirmed = reconcile(record, raw)
    if "turn_binding" not in record:
        if "turn_evidence" in record or "turn_requests" in record:
            raise ValueError("Unbound turn evidence")
        return breakdown, confirmed, None
    split = record.get("task") in ("public_read", "authorized_handoff") or record["app"] == "codex-review"
    if record["turn_binding"] != TURN_BINDING or split != (breakdown is not None):
        raise ValueError("Missing or unknown turn binding")
    client = record.get("worker", {}).get("client_stop")
    if client is not None and client_stop_code(client) != client:
        raise ValueError("Invalid client stop code")
    rows = [json.loads(line) for line in raw.splitlines()]
    attempt = record["attempt_id"]
    all_rows = analyze_turn(
        rows, attempt=attempt, client_stop=None if split else client, overflow=receipt["overflow"]
    )
    if split:
        # No model role can be assigned to a local rejection. Only the overall
        # view counts these. Never compare a review's stop with the client end.
        frames = record[_frames_key(record)]
        sent = (row for row in rows if row["phase"] != "rejected")
        reviews = {row["sequence"]: frame["review_schema"] for row, frame in zip(sent, frames, strict=True)}
        task_ids = frozenset(i for i, review in reviews.items() if not review)
        review_ids = frozenset(i for i, review in reviews.items() if review)
        evidence = {
            "overall": {
                k: v for k, v in all_rows.items() if k not in ("outcome", "model_stop", "client_stop", "cutoff")
            },
            "task": analyze_turn(rows, attempt=attempt, client_stop=client, sequences=task_ids),
            "review": analyze_turn(rows, attempt=attempt, sequences=review_ids) if review_ids else None,
        }
    else:
        evidence = {"undifferentiated": all_rows}
    # Keep JSON booleans distinct from counts when rechecking stored diagnostics.
    if replay and json.dumps(record.get("turn_evidence"), sort_keys=True) != json.dumps(
        evidence, sort_keys=True
    ):
        raise ValueError("Inconsistent turn evidence")
    return breakdown, confirmed, evidence
