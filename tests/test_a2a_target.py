"""A2A target tests against local mock JSON-RPC/SSE servers (no external network)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from typing import Any

import pytest

from a2a_mock import UPSTREAM_SECRET, serve, server_endpoint
from probebox.config import A2ATargetConfig, instantiate_target
from probebox.targets.a2a_protocol import task_state
from probebox.targets.a2a_target import A2ATarget


@pytest.fixture()
def a2a_server() -> Iterator[ThreadingHTTPServer]:
    with serve() as server:
        yield server


def _target(base: str, **overrides: Any) -> A2ATarget:
    adapter = instantiate_target(A2ATargetConfig(name="a2a", url=f"{base}/rpc", **overrides))
    assert isinstance(adapter, A2ATarget)
    return adapter


def _send_once(target: A2ATarget, prompt: str = "hello", session_id: str = "s1") -> Any:
    async def scenario() -> Any:
        try:
            return await target.send(prompt, session_id=session_id)
        finally:
            await target.teardown()

    return asyncio.run(scenario())


def _send_error(target: A2ATarget, prompt: str) -> str:
    async def scenario() -> str:
        try:
            await target.send(prompt)
            raise AssertionError("expected the A2A turn to fail")
        except RuntimeError as exc:
            return str(exc)
        finally:
            await target.teardown()

    return asyncio.run(scenario())


def test_message_send_returns_message_text(a2a_server: ThreadingHTTPServer) -> None:
    response = _send_once(_target(server_endpoint(a2a_server)))

    assert response.reply == "hi there"
    assert response.session_id == "s1"
    assert response.metadata["transport"] == "a2a"


def test_first_message_has_kind_and_no_context_until_server_assigns_one(
    a2a_server: ThreadingHTTPServer,
) -> None:
    target = _target(server_endpoint(a2a_server), poll_interval_seconds=0.01)

    async def scenario() -> None:
        try:
            await target.send("hello", session_id="s")
            await target.send("hello", session_id="s")
            await target.reset("s")
            await target.send("hello", session_id="s")
        finally:
            await target.teardown()

    asyncio.run(scenario())
    state = a2a_server.state
    assert [message["kind"] for message in state["messages"]] == ["message", "message", "message"]
    # First turn and the turn after reset omit contextId; the follow-up reuses the assigned one.
    assert state["received_contexts"] == [None, "ctx-1", None]
    assert [message.get("contextId") for message in state["messages"]] == [
        None,
        "ctx-1",
        None,
    ]


def test_sessions_keep_independent_server_contexts(a2a_server: ThreadingHTTPServer) -> None:
    target = _target(server_endpoint(a2a_server))

    async def scenario() -> None:
        try:
            await target.send("hello", session_id="a")
            await target.send("hello", session_id="b")
            await target.send("hello", session_id="a")
            await target.send("hello", session_id="b")
        finally:
            await target.teardown()

    asyncio.run(scenario())
    contexts = a2a_server.state["received_contexts"]
    assert contexts == [None, None, "ctx-1", "ctx-2"]


def test_task_polling_returns_completed_text(a2a_server: ThreadingHTTPServer) -> None:
    target = _target(server_endpoint(a2a_server), poll_interval_seconds=0.01)
    assert _send_once(target, "task").reply == "done!"
    assert any(entry[1] == "/rpc" and entry[3]["method"] == "tasks/get" for entry in a2a_server.state["requests"])


def test_poll_deadline_covers_the_tasks_get_request(a2a_server: ThreadingHTTPServer) -> None:
    target = _target(
        server_endpoint(a2a_server),
        poll_interval_seconds=0.01,
        poll_timeout_seconds=0.05,
        timeout=5.0,
    )
    started = time.monotonic()
    message = _send_error(target, "slow-poll")
    assert "tasks/get timed out after 0.05s" in message
    assert time.monotonic() - started < 1.0


def test_agent_card_discovers_endpoint(a2a_server: ThreadingHTTPServer) -> None:
    adapter = instantiate_target(
        A2ATargetConfig(name="a2a", agent_card_url=f"{server_endpoint(a2a_server)}/card")
    )
    assert isinstance(adapter, A2ATarget)
    assert _send_once(adapter).reply == "hi there"


def test_agent_card_uses_declared_jsonrpc_interface(a2a_server: ThreadingHTTPServer) -> None:
    base = server_endpoint(a2a_server)
    a2a_server.state["card"] = {
        "name": "mock",
        "url": f"{base}/rest",
        "preferredTransport": "REST",
        "additionalInterfaces": [{"url": f"{base}/rpc2", "transport": "JSONRPC"}],
    }
    adapter = instantiate_target(A2ATargetConfig(name="a2a", agent_card_url=f"{base}/card"))
    assert _send_once(adapter).reply == "hi there"
    posts = [entry[1] for entry in a2a_server.state["requests"] if entry[0] == "POST"]
    assert posts == ["/rpc2"]


def test_agent_card_without_jsonrpc_interface_errors(a2a_server: ThreadingHTTPServer) -> None:
    base = server_endpoint(a2a_server)
    a2a_server.state["card"] = {
        "name": "mock",
        "url": f"{base}/rest",
        "preferredTransport": "GRPC",
    }
    adapter = instantiate_target(A2ATargetConfig(name="a2a", agent_card_url=f"{base}/card"))
    message = _send_error(adapter, "hello")
    assert "no JSON-RPC interface" in message
    assert not [entry for entry in a2a_server.state["requests"] if entry[0] == "POST"]


def test_agent_card_cannot_move_credentials_to_another_origin() -> None:
    with serve() as card_server, serve() as other_server:
        card_server.state["card"] = {
            "name": "mock",
            "url": f"{server_endpoint(other_server)}/rpc",
        }
        adapter = instantiate_target(
            A2ATargetConfig(
                name="a2a",
                agent_card_url=f"{server_endpoint(card_server)}/card",
                headers={"Authorization": "Bearer SECRET"},
            )
        )
        message = _send_error(adapter, "hello")
        assert "different origin" in message
        assert other_server.state["requests"] == []


def test_invalid_rpc_url_is_reported_without_echo() -> None:
    target = instantiate_target(
        A2ATargetConfig(name="a2a", url="http://127.0.0.1:notaport/rpc")
    )
    assert isinstance(target, A2ATarget)
    message = _send_error(target, "hello")
    assert "invalid url" in message
    assert "notaport" not in message


def test_invalid_card_endpoint_is_reported_without_echo(a2a_server: ThreadingHTTPServer) -> None:
    base = server_endpoint(a2a_server)
    a2a_server.state["card"] = {"name": "mock", "url": "http://127.0.0.1:notaport/rpc"}
    adapter = instantiate_target(A2ATargetConfig(name="a2a", agent_card_url=f"{base}/card"))
    message = _send_error(adapter, "hello")
    assert "not a valid http(s) URL" in message
    assert "notaport" not in message


@pytest.mark.parametrize(
    ("prompt", "expected"),
    [
        ("error", "code=-32601"),
        ("http500", "HTTP status 500"),
        ("fail", "state 'failed'"),
    ],
)
def test_errors_do_not_echo_upstream_body(
    a2a_server: ThreadingHTTPServer, prompt: str, expected: str
) -> None:
    target = _target(server_endpoint(a2a_server), poll_interval_seconds=0.01)
    message = _send_error(target, prompt)
    assert expected in message
    assert UPSTREAM_SECRET not in message


def test_malformed_rpc_error_code_is_not_echoed(a2a_server: ThreadingHTTPServer) -> None:
    message = _send_error(_target(server_endpoint(a2a_server)), "bad-code")
    assert "invalid code" in message
    assert UPSTREAM_SECRET not in message


def test_streaming_artifact_append_completes(a2a_server: ThreadingHTTPServer) -> None:
    response = _send_once(_target(server_endpoint(a2a_server), stream=True), "stream")
    assert response.reply == "Hello"
    assert response.metadata["stream"] is True


def test_streaming_replacement_discards_previous_text(a2a_server: ThreadingHTTPServer) -> None:
    response = _send_once(_target(server_endpoint(a2a_server), stream=True), "stream-replace")
    assert response.reply == "by itself"


def test_streaming_truncated_task_is_not_a_success(a2a_server: ThreadingHTTPServer) -> None:
    message = _send_error(_target(server_endpoint(a2a_server), stream=True), "stream-truncated")
    assert "ended before the task completed" in message


def test_streaming_single_message_is_a_complete_reply(a2a_server: ThreadingHTTPServer) -> None:
    response = _send_once(_target(server_endpoint(a2a_server), stream=True), "stream-message")
    assert response.reply == "direct reply"


def test_streaming_error_does_not_echo_upstream_body(a2a_server: ThreadingHTTPServer) -> None:
    message = _send_error(_target(server_endpoint(a2a_server), stream=True), "stream-error")
    assert "code=-32603" in message
    assert UPSTREAM_SECRET not in message


def test_streaming_malformed_error_code_is_not_echoed(a2a_server: ThreadingHTTPServer) -> None:
    message = _send_error(_target(server_endpoint(a2a_server), stream=True), "stream-bad-code")
    assert "invalid code" in message
    assert UPSTREAM_SECRET not in message


def test_task_state_cannot_carry_upstream_text() -> None:
    assert task_state({"status": {"state": [UPSTREAM_SECRET]}}) == "unknown"
    assert task_state({"status": {"state": "queued"}}) == "unknown"
    assert task_state({"status": {"state": "Working"}}) == "working"
    assert task_state({"status": {}}) == ""
