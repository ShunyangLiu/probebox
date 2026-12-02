"""A scripted ACP agent over stdio, used by `test_acp_target.py`.

Usage: python -u acp_mock_agent.py <log_path>

Every event is appended to the JSON-lines log so the tests can assert what the agent received
(session parameters, prompt text, permission answers, cancel notifications). Prompt words select
the scenario: `permission`, `unknown`, `slow`, `crash`, `empty`; anything else streams a reply.
"""

from __future__ import annotations

import json
import os
import sys

log_file = open(sys.argv[1], "a", encoding="utf-8", buffering=1)  # noqa: SIM115


def record(event: str, **fields: object) -> None:
    log_file.write(json.dumps({"event": event, **fields}) + "\n")


def send(payload: dict[str, object]) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def read_message() -> dict[str, object] | None:
    line = sys.stdin.readline()
    if not line:
        return None
    try:
        message = json.loads(line)
    except ValueError:
        return None
    return message if isinstance(message, dict) else None


def await_reply(request_id: int) -> dict[str, object] | None:
    while True:
        message = read_message()
        if message is None:
            return None
        if message.get("id") == request_id:
            return message


def prompt_text(params: dict[str, object]) -> str:
    parts = params.get("prompt")
    if not isinstance(parts, list):
        return ""
    return "".join(
        part["text"] for part in parts if isinstance(part, dict) and isinstance(part.get("text"), str)
    )


record("start", pid=os.getpid(), value=os.environ.get("ACP_MOCK_VALUE"))
session_count = 0

while True:
    message = read_message()
    if message is None:
        break
    method, request_id, params = message.get("method"), message.get("id"), message.get("params") or {}
    if not isinstance(params, dict):
        params = {}
    if method == "initialize":
        record("initialize", protocol=params.get("protocolVersion"))
        send({"jsonrpc": "2.0", "id": request_id, "result": {"protocolVersion": 1, "agentCapabilities": {}}})
    elif method == "session/new":
        session_count += 1
        record("session_new", session_id=f"sess-{session_count}", **params)
        send({"jsonrpc": "2.0", "id": request_id, "result": {"sessionId": f"sess-{session_count}"}})
    elif method == "session/cancel":
        record("cancel", **params)
    elif method == "session/prompt":
        text = prompt_text(params)
        record("prompt", **params, text=text)
        if "crash" in text:
            record("crash")
            break
        if "slow" in text:
            record("slow")
            continue
        if "permission" in text:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 9001,
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": params.get("sessionId"),
                        "toolCall": {"toolCallId": "call-1", "title": "write file"},
                        "options": [
                            {"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"},
                            {"optionId": "allow-always", "name": "Always", "kind": "allow_always"},
                            {"optionId": "reject-once", "name": "Reject", "kind": "reject_once"},
                        ],
                    },
                }
            )
            record("permission", answer=await_reply(9001))
        if "unknown" in text:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 9002,
                    "method": "fs/read_text_file",
                    "params": {"sessionId": params.get("sessionId"), "path": "/tmp/secret"},
                }
            )
            record("unknown", answer=await_reply(9002))
        if "empty" not in text:
            for chunk in ("Hello", ", ", "world"):
                send(
                    {
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": params.get("sessionId"),
                            "update": {
                                "sessionUpdate": "agent_message_chunk",
                                "content": {"type": "text", "text": chunk},
                            },
                        },
                    }
                )
        send({"jsonrpc": "2.0", "id": request_id, "result": {"stopReason": "end_turn"}})
    elif request_id is not None:
        send({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Method not found"}})
