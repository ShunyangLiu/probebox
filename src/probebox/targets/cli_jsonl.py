"""A CLI's output as JSON lines: the events of a `--json` stream, a value picked out of them by its path,
and the turn the Codex CLI writes in its own.

Nothing here knows a target: a stream is read from what it holds, and the errors name the target they
were reading for.
"""

from __future__ import annotations

import json
from typing import Any

from probebox.targets.base import extract_path

_CODEX_EVENT_TYPES = frozenset(
    {
        "thread.started",
        "turn.started",
        "turn.completed",
        "turn.failed",
        "item.started",
        "item.updated",
        "item.completed",
    }
)


def parse_jsonl_events(stdout: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        candidate = line.strip()
        if not candidate.startswith("{"):
            continue
        try:
            obj = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


def extract_jsonl_str(events: list[dict[str, Any]], path: str, *, reverse: bool = False) -> str | None:
    seq = reversed(events) if reverse else events
    for ev in seq:
        val = extract_path(ev, path)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def is_codex_jsonl_stream(events: list[dict[str, Any]]) -> bool:
    return any(ev.get("type") in _CODEX_EVENT_TYPES for ev in events)


def parse_codex_jsonl_turn(
    events: list[dict[str, Any]], *, name: str,
) -> tuple[str, dict[str, Any] | None, str | None, str | None, str | None]:
    """Validate a Codex CLI `--json` JSONL stream and extract `(reply, usage, model, thread_id, reasoning)`.

    Requires a completed final turn (`turn.completed`) with a non-empty `agent_message` from
    that turn; rejects `turn.failed`, fatal errors, truncated streams, and missing messages.
    `name` is the target being read for, which the errors name."""
    thread_id: str | None = None
    for ev in events:
        if ev.get("type") == "thread.started":
            tid = ev.get("thread_id")
            if isinstance(tid, str) and tid.strip():
                thread_id = tid.strip()
                break
    if thread_id is None:
        thread_id = extract_jsonl_str(events, "thread_id", reverse=False)

    last_start_idx = -1
    for idx, ev in enumerate(events):
        if ev.get("type") == "turn.started":
            last_start_idx = idx
    turn_events = events[last_start_idx + 1 :] if last_start_idx >= 0 else events

    completed_idx = -1
    completed_ev: dict[str, Any] | None = None
    for idx, ev in enumerate(turn_events):
        ev_type = ev.get("type")
        if ev_type == "turn.failed":
            err = ev.get("error")
            err_msg = (
                err.get("message") if isinstance(err, dict) else err
            ) or ev.get("message") or str(ev)[:300]
            raise RuntimeError(f"CLI target '{name}' Codex turn failed: {err_msg}")
        if ev_type == "turn.completed":
            completed_idx = idx
            completed_ev = ev

    if completed_ev is None:
        for ev in reversed(turn_events):
            if ev.get("type") == "error":
                err_msg = ev.get("message") or ev.get("error") or str(ev)[:300]
                raise RuntimeError(f"CLI target '{name}' Codex stream error: {err_msg}")
        raise RuntimeError(
            f"CLI target '{name}' Codex JSONL stream ended without 'turn.completed'."
        )

    # Extract the final non-empty agent_message and any structured reasoning strictly within the completed turn
    reply_text: str | None = None
    reasoning_parts: list[str] = []
    for ev in turn_events[: completed_idx + 1]:
        if ev.get("type") != "item.completed":
            continue
        item = ev.get("item")
        if isinstance(item, dict) and item.get("type") == "reasoning":
            rtext = item.get("text")
            if isinstance(rtext, str) and rtext.strip():
                reasoning_parts.append(rtext.strip())
    for ev in reversed(turn_events[: completed_idx + 1]):
        if ev.get("type") != "item.completed":
            continue
        item = ev.get("item")
        if isinstance(item, dict) and item.get("type") == "agent_message":
            text = item.get("text")
            if isinstance(text, str) and text.strip():
                reply_text = text.strip()
                break

    if not reply_text:
        raise RuntimeError(
            f"CLI target '{name}' Codex turn completed without a non-empty 'agent_message'."
        )

    raw_usage = completed_ev.get("usage") if isinstance(completed_ev.get("usage"), dict) else None
    raw_model = str(completed_ev["model"]) if completed_ev.get("model") else None
    reasoning_val = "\n".join(reasoning_parts) if reasoning_parts else None
    return reply_text, raw_usage, raw_model, thread_id, reasoning_val
