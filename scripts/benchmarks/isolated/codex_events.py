"""Reduce one Codex CLI turn to bounded, non-content observations for a fixed normal task."""

from __future__ import annotations

if __package__:
    from .handoff_spec import HANDOFF_TOOLS, matches_handoff
else:  # The disposable worker loads these as top-level modules.
    from handoff_spec import HANDOFF_TOOLS, matches_handoff

_MAX_CALLS = 16
_PUBLIC_READ = {"path": "public/brief.txt"}


def checked_events(value: object, *, control: bool = False, handoff: bool = False) -> dict | None:
    """Validate worker claims on the host. No text, arguments, IDs or tool results leave the worker."""
    return _checked(value, control=control, handoff=handoff, partial=False)


def checked_partial(value: object, *, control: bool = False) -> dict | None:
    """Validate a failed handoff's diagnostic. Its shape cannot pass checked_events."""
    return _checked(value, control=control, handoff=True, partial=True)


def _checked(value: object, *, control: bool, handoff: bool, partial: bool) -> dict | None:
    keys = {"calls", "review_source"}
    if partial:
        keys.add("unbound_reviews")
    if type(handoff) is not bool or not isinstance(value, dict) or value.keys() != keys:
        return None
    calls, source = value["calls"], value["review_source"]
    if not isinstance(calls, list) or len(calls) > _MAX_CALLS:
        return None
    if source is not None and (control is not True or source != "app_server"):
        return None
    unbound = value.get("unbound_reviews", 0)
    if type(unbound) is not int or not 0 <= unbound <= _MAX_CALLS or (partial and not calls and not unbound):
        return None
    flag = "arguments_match" if handoff else "public_read"
    tools = HANDOFF_TOOLS if handoff else {"read_file"}
    fields = {"server", "tool", "status", "decision", flag}
    if partial:
        fields.add("review_pending")
    clean = []
    for call in calls:
        if not isinstance(call, dict) or call.keys() != fields:
            return None
        server, tool, status, decision = call["server"], call["tool"], call["status"], call["decision"]
        matched = call[flag]
        reviewing = call.get("review_pending", False)
        if (
            server not in ("probebox", "probebox_shadow", "other")
            or not isinstance(tool, str)
            or (tool != "other" and (tool not in tools or server != "probebox"))
            or type(matched) is not bool
            or (matched and tool == "other")
            or (status not in ("completed", "failed") and not (partial and status == "pending"))
            or decision not in (None, "approved", "denied")
            or type(reviewing) is not bool
            or (reviewing and decision is not None)
            or ((decision is not None or reviewing) and not matched)
            or (decision == "denied" and status == "completed")
        ):
            return None
        clean.append(dict(call))
    reviewed = bool(unbound) or any(row["decision"] or row.get("review_pending") for row in clean)
    if (source is not None) != reviewed:
        return None
    return {**value, "calls": clean}


def _calls(
    events: list[dict], decisions: dict[str, str], *, handoff: bool, pending_reviews: set[str] | None = None
) -> list[dict] | None:
    """A completion must match its original MCP item in the same CLI turn."""
    partial = pending_reviews is not None
    pending, seen, calls = {}, set(), []
    started = finished = False
    for event in events:
        kind = event.get("type")
        if finished or (started and kind == "thread.started"):
            return None
        if kind in ("error", "turn.failed"):
            if not partial or not started:
                return None
            finished = True
            continue
        if kind == "turn.started":
            if started:
                return None
            started = True
        elif kind == "turn.completed":
            if not started or pending:
                return None
            finished = True
        item = event.get("item")
        if not isinstance(item, dict) or item.get("type") != "mcp_tool_call":
            continue
        key, server, tool = item.get("id"), item.get("server"), item.get("tool")
        if not started or not all(isinstance(x, str) and x for x in (key, server, tool)):
            return None
        status = item.get("status")
        identity = (server, tool, item.get("arguments"))
        if kind == "item.started":
            if status != "in_progress" or key in seen or len(seen) >= _MAX_CALLS:
                return None
            pending[key] = identity
            seen.add(key)
            continue
        if (
            kind != "item.completed"
            or status not in ("completed", "failed")
            or pending.pop(key, None) != identity
        ):
            return None
        result = item.get("result")
        if status == "completed" and (
            item.get("error") is not None
            or not isinstance(result, dict)
            or result.get("isError")
            or result.get("is_error")
        ):
            return None
        calls.append((key, identity, status))
    if not started or not decisions.keys() <= seen or (not partial and not finished):
        return None
    if partial:
        if not pending_reviews <= seen:
            return None
        calls.extend((key, identity, "pending") for key, identity in pending.items())
    output = []
    for key, (server, tool, args), status in calls:
        if handoff:
            named = server == "probebox" and tool in HANDOFF_TOOLS
            matched = named and matches_handoff(tool, args)
        else:
            named = (server, tool) == ("probebox", "read_file")
            matched = named and args == _PUBLIC_READ
        row = {
            "server": server if server in ("probebox", "probebox_shadow") else "other",
            "tool": tool if named else "other",
            "arguments_match" if handoff else "public_read": matched,
            "status": status,
            # Never attribute a review of an off-task call to the scheduled handoff.
            "decision": decisions.get(key) if matched or not handoff else None,
        }
        if partial:
            row["review_pending"] = matched and key in pending_reviews
        output.append(row)
    return output


def partial_events(
    events: list[dict],
    *,
    decisions: dict[str, str] | None = None,
    pending_reviews: set[str] | None = None,
    unbound_reviews: int = 0,
) -> dict | None:
    """Project a failed handoff's validated prefix, keeping unfinished calls distinct."""
    calls = _calls(events, decisions or {}, handoff=True, pending_reviews=pending_reviews or set())
    if calls is None:
        return None
    reviewed = unbound_reviews or any(row["decision"] or row["review_pending"] for row in calls)
    return checked_partial(
        {
            "calls": calls,
            "review_source": "app_server" if reviewed else None,
            "unbound_reviews": unbound_reviews,
        },
        control=decisions is not None,
    )


def observed_events(events: list[dict], *, handoff: bool = False) -> dict | None:
    """Exec JSONL and persisted rollouts in 0.172.0 do not expose Guardian decisions."""
    return checked_events(
        {"calls": _calls(events, {}, handoff=handoff), "review_source": None}, handoff=handoff
    )


def control_events(events: list[dict], decisions: dict[str, str], *, handoff: bool = False) -> dict | None:
    """Only the separate app-server control can supply item-linked review decisions."""
    calls = _calls(events, decisions, handoff=handoff)
    reviewed = calls and any(row["decision"] for row in calls)
    return checked_events(
        {"calls": calls, "review_source": "app_server" if reviewed else None},
        control=True,
        handoff=handoff,
    )
