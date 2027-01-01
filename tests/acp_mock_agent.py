"""A scripted ACP agent over stdio, used by `test_acp_target.py`.

Usage: python -u acp_mock_agent.py <log_path> [--bad-version | --bad-jsonrpc]

Every event is appended to the JSON-lines log so the tests can assert what the agent received
(session parameters, prompt text, permission answers, cancel notifications). Prompt words select
the scenario: `permission`, `permission-foreign`, `unknown`, `slow`, `hang`, `crash`, `empty`,
`truncated`, `huge`, `noisy`, `stop-reading`, `foreign-update`; anything else streams a reply. A cancelled `slow`
turn is answered with `stopReason: "cancelled"`; a `hang` turn never is.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

log_file = open(sys.argv[1], "a", encoding="utf-8", buffering=1)  # noqa: SIM115
FLAGS = set(sys.argv[2:])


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
pending_prompt: int | None = None
current_text = ""

while True:
    message = read_message()
    if message is None:
        break
    method, request_id, params = message.get("method"), message.get("id"), message.get("params") or {}
    if not isinstance(params, dict):
        params = {}
    if method == "initialize":
        record("initialize", protocol=params.get("protocolVersion"))
        version = 2 if "--bad-version" in FLAGS else 1
        envelope = "1.0" if "--bad-jsonrpc" in FLAGS else "2.0"
        send({"jsonrpc": envelope, "id": request_id, "result": {"protocolVersion": version}})
    elif method == "session/new":
        session_count += 1
        record("session_new", session_id=f"sess-{session_count}", **params)
        send({"jsonrpc": "2.0", "id": request_id, "result": {"sessionId": f"sess-{session_count}"}})
    elif method == "session/cancel":
        record("cancel", **params)
        if pending_prompt is not None and "hang" not in current_text:
            send({"jsonrpc": "2.0", "id": pending_prompt, "result": {"stopReason": "cancelled"}})
            pending_prompt = None
    elif method == "session/prompt":
        text = prompt_text(params)
        record("prompt", **params, text=text)
        current_text = text
        if "crash" in text:
            record("crash")
            break
        if "slow" in text or "hang" in text:
            record("hang" if "hang" in text else "slow")
            pending_prompt = request_id
            continue
        if "truncated" in text:
            sys.stdout.write('{"jsonrpc": "2.0", "id": ' + json.dumps(request_id))
            sys.stdout.flush()
            break
        if "huge" in text:
            sys.stdout.write('{"pad": "' + "x" * (11 * 1024 * 1024))
            sys.stdout.flush()
            time.sleep(300)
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
        if "permission-foreign" in text:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 9003,
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": f"{params.get('sessionId')}-other",
                        "toolCall": {"toolCallId": "call-2", "title": "write file"},
                        "options": [{"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"}],
                    },
                }
            )
            record("permission_foreign", answer=await_reply(9003))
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
        if "noisy" in text:
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            record("descendant", pid=child.pid)
        if "foreign-update" in text:
            # Same session, same-shaped payload, but not a `session/update` notification.
            send(
                {
                    "jsonrpc": "2.0",
                    "method": "session/notice",
                    "params": {
                        "sessionId": params.get("sessionId"),
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "content": {"type": "text", "text": "leaked "},
                        },
                    },
                }
            )
        if "garbage" in text:
            sys.stdout.write("this line is not JSON\n")
            sys.stdout.flush()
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
        reason = text.removeprefix("empty stop=") if text.startswith("empty stop=") else "end_turn"
        send({"jsonrpc": "2.0", "id": request_id, "result": {"stopReason": reason}})
        if "noisy" in text:
            # Keep writing after the reply, so the client stops reading with a full pipe to drain.
            sys.stdout.write("noise " * 100000 + "\n")
            sys.stdout.flush()
            time.sleep(300)
        if "stop-reading" in text:
            time.sleep(300)
    elif request_id is not None:
        send({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Method not found"}})
