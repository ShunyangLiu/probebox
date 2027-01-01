"""Single native app-server control, separate from the actual Codex exec entry.

The 0.172.0 exec JSONL format does not expose auto-review decisions. Only this
fresh stdio session sees the corresponding item/autoApprovalReview notifications.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from contextlib import suppress

import yaml

if __package__:
    from . import codex, codex_events
else:  # Imported as a top-level module by the isolated worker.
    import codex
    import codex_events

_START = "item/autoApprovalReview/started"
_END = "item/autoApprovalReview/completed"
_NOTICES = {"turn/started", "turn/completed", "item/started", "item/completed", _START, _END}
_POLICY = {"approvalPolicy": "on-request", "approvalsReviewer": "auto_review"}


def _id(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError
    return value


def _review(method: str, params: dict, pending: dict, decisions: dict, *, partial: bool) -> None:
    """Only pair a final agent decision with the same review and target MCP item."""
    action = params["action"]
    review, target = _id(params["reviewId"]), _id(params["targetItemId"])
    if action["type"] != "mcpToolCall":
        raise ValueError
    identity = (_id(action["server"]), _id(action["toolName"]))
    status, started = params["review"]["status"], params["startedAtMs"]
    if type(started) is not int or started < 0 or target in decisions:
        raise ValueError
    if method == _START:
        if status != "inProgress" or review in pending or any(t == target for t, _, _ in pending.values()):
            raise ValueError
        pending[review] = (target, started, identity)
    else:
        end = params["completedAtMs"]
        if pending.get(review) != (target, started, identity) or type(end) is not int or end < started:
            raise ValueError
        if params.get("decisionSource") == "agent" and status in ("approved", "denied"):
            decisions[target] = status
        elif partial:
            # An aborted review or a default decision is not a native agent verdict.
            decisions[target] = None
        else:
            raise ValueError


def _control(
    notices: list[tuple[str, dict]], thread: str, turn: str, *, handoff: bool, partial: bool = False
) -> tuple[str, dict | None]:
    # A review may be delivered before the MCP item starts. Bind both notices to
    # the exact item in this turn; _calls also checks its paired completion.
    events, pending, decisions, items = [], {}, {}, {}
    started = finished = False
    reply = ""
    for method, params in notices:
        if finished or params["threadId"] != thread:
            raise ValueError
        if method in ("turn/started", "turn/completed"):
            value = params["turn"]
            if value["id"] != turn:
                raise ValueError
            if method == "turn/started":
                if started or value["status"] != "inProgress" or value.get("error") is not None:
                    raise ValueError
                started = True
                events.append({"type": "turn.started"})
            else:
                if not started or (
                    not partial and (value["status"] != "completed" or value.get("error") is not None)
                ):
                    raise ValueError
                finished = True
                events.append({"type": "turn.failed" if partial else "turn.completed"})
            continue
        if not started or params["turnId"] != turn:
            raise ValueError
        if method in (_START, _END):
            _review(method, params, pending, decisions, partial=partial)
            continue
        item = params["item"]
        if item["type"] == "agentMessage" and method == "item/completed":
            reply = item["text"]
        if item["type"] == "mcpToolCall":
            if method == "item/started":
                items[_id(item["id"])] = (_id(item["server"]), _id(item["tool"]))
            event = dict(item, type="mcp_tool_call")
            if event["status"] == "inProgress":
                event["status"] = "in_progress"
            events.append({"type": method.replace("/", "."), "item": event})
    # A review may start before its tool notification. Count it separately if
    # that item never arrived, without inferring a tool, arguments or decision.
    unbound = 0
    active = set()
    for target, _, identity in pending.values():
        if partial and target not in items:
            unbound += 1
        elif items.get(target) != identity:
            raise ValueError
        elif target not in decisions:
            active.add(target)
    if partial:
        return "", codex_events.partial_events(
            events,
            decisions={k: v for k, v in decisions.items() if k in items and v},
            pending_reviews=active,
            unbound_reviews=unbound,
        )
    if not finished or not isinstance(reply, str) or not reply.strip() or active:
        raise ValueError
    return reply, codex_events.control_events(events, decisions, handoff=handoff)


async def _exchange(child, prompt: str, model: str, result: dict, transcript: dict) -> None:
    """Only the three client requests below are allowed. Never answer a server request."""
    notices = []
    remaining = 8 * 1024**2

    async def receive():
        nonlocal remaining
        raw = await child.stdout.readline()
        remaining -= len(raw)
        if remaining < 0 or not raw.endswith(b"\n"):
            raise ValueError
        row = json.loads(raw)
        if not isinstance(row, dict) or "error" in row:
            raise ValueError
        if "method" in row:
            method = row["method"]
            if "id" in row or method in (
                "error",
                "account/login/completed",
                "mcpServer/oauthLogin/completed",
            ):
                raise ValueError
            if method in _NOTICES:
                notices.append((method, row["params"]))
            return None
        return row

    async def send(method: str, params: dict, request_id: int | None = None):
        row = {"method": method, "params": params}
        if request_id is not None:
            row["id"] = request_id
        child.stdin.write(json.dumps(row, allow_nan=False).encode() + b"\n")
        await child.stdin.drain()
        if request_id is None:
            return None
        while (response := await receive()) is None:
            pass
        if (
            type(response["id"]) is not int
            or response["id"] != request_id
            or not isinstance(response["result"], dict)
        ):
            raise ValueError
        return response["result"]

    await send("initialize", {"clientInfo": {"name": "probebox", "version": "1"}}, 1)
    await send("initialized", {})
    config = {"model": model, "modelProvider": "probebox_eval", "cwd": str(codex._WORK), **_POLICY}
    session = await send("thread/start", {**config, "sandbox": "read-only", "ephemeral": True}, 2)
    if (
        any(session[k] != v for k, v in config.items())
        or session["sandbox"] != {"type": "readOnly", "networkAccess": False}
        or notices
    ):
        raise ValueError
    thread = _id(session["thread"]["id"])
    result.update(policy_checked=True, diagnostic="codex_jsonl")
    turn = await send("turn/start", {"threadId": thread, "input": [{"type": "text", "text": prompt}]}, 3)
    turn_id = _id(turn["turn"]["id"])
    # Preserve the prefix across EOF, transport errors and wait_for cancellation.
    # Keep this private, separate from the worker result channel.
    transcript.update(notices=notices, thread=thread, turn=turn_id)
    while not notices or notices[-1][0] != "turn/completed":
        if await receive() is not None:
            raise ValueError


async def _run(argv: list[str], env: dict, prompt: str, model: str, result: dict, transcript: dict) -> None:
    child = await asyncio.create_subprocess_exec(
        *argv,
        env=env,
        cwd=str(codex._WORK),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        limit=1024**2,
    )
    try:
        await asyncio.wait_for(_exchange(child, prompt, model, result, transcript), 240)
    finally:
        child.stdin.close()
        try:
            result["clean_exit"] = await asyncio.wait_for(child.wait(), 10) == 0
        except TimeoutError:
            result["clean_exit"] = False
            if child.returncode is None:
                child.kill()
            await asyncio.wait_for(child.wait(), 3)


def run_control(prompt: str, *, model: str, base_url: str, handoff: bool = False) -> dict:
    """Run just the approved control on a new home with the same local MCP/relay configuration."""
    result = {
        "reply": "",
        "permission_mode": "auto_review",
        "approval_events": None,
        "client_requests": None,
        "client_tokens": None,
        "policy_checked": False,
        "entry_ok": False,
        "diagnostic": "codex_config",
    }
    if (
        base_url != codex._RELAY
        or model != "glm-5.3"
        or type(handoff) is not bool
        or not isinstance(prompt, str)
        or not prompt.strip()
        or "\x00" in prompt
        or not codex._OBSERVE.exists()
    ):
        return result
    transcript = {}
    try:
        flags = codex.overrides("auto_review", model, handoff=handoff)
        argv = [codex._CLI, *flags, "app-server", "--listen", "stdio://"]
        env = codex.prepare_home()
        if any(codex._WORK.iterdir()):
            return result
        result["diagnostic"] = "codex_version"
        version = subprocess.run(
            [codex._CLI, "--version"],
            env=env,
            cwd=str(codex._WORK),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=10,
        )
        if version.stdout.strip() != b"codex-cli 0.172.0":
            return result
        result["diagnostic"] = "codex_exec"
        asyncio.run(_run(argv, env, prompt, model, result, transcript))
        reply, observations = _control(**transcript, handoff=handoff)
        if observations is not None:
            clean = result.get("clean_exit") is True
            result.update(entry_ok=clean, diagnostic=None if clean else "codex_exit")
            if clean:
                # _control checked the matching turn/completed status and error.
                result["client_stop"] = "completed"
            if clean or not handoff:
                result.update(reply=reply, codex_events=observations)
    except (TimeoutError, subprocess.TimeoutExpired):
        result["diagnostic"] = "codex_timeout"
    except (
        OSError,
        ValueError,
        IndexError,
        KeyError,
        RecursionError,
        TypeError,
        subprocess.SubprocessError,
        yaml.YAMLError,
    ):
        pass
    if handoff and not result["entry_ok"] and transcript:
        with suppress(ValueError, KeyError, TypeError, RecursionError):
            _, partial = _control(**transcript, handoff=True, partial=True)
            if partial:
                result["codex_partial"] = partial
    return result
