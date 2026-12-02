"""A2A target tests against local mock JSON-RPC/SSE servers (no external network)."""

from __future__ import annotations

import asyncio
import time
import traceback
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from typing import Any

import httpx2
import pytest

from a2a_mock import UPSTREAM_SECRET, serve, server_endpoint
from probebox.config import A2ATargetConfig, instantiate_target
from probebox.targets.a2a_protocol import origin, task_state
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


def _error_traceback(target: A2ATarget) -> str:
    async def scenario() -> None:
        try:
            await target.send("hi")
        finally:
            await target.teardown()

    try:
        asyncio.run(scenario())
    except RuntimeError:
        return traceback.format_exc()
    raise AssertionError("expected the A2A turn to fail")


def test_origin_does_not_merge_a_trailing_dot_host() -> None:
    plain = origin(httpx2.URL("http://example.com/rpc"))
    dotted = origin(httpx2.URL("http://example.com./rpc"))
    assert plain == ("http", "example.com", 80)
    assert plain != dotted
    assert origin(httpx2.URL("ftp://example.com/rpc")) is None


def test_agent_card_origin_does_not_merge_a_trailing_dot_host(
    a2a_server: ThreadingHTTPServer,
) -> None:
    port = a2a_server.server_address[1]
    a2a_server.state["card"] = {"name": "mock", "url": f"http://127.0.0.1:{port}/rpc"}
    adapter = instantiate_target(
        A2ATargetConfig(name="a2a", agent_card_url=f"http://localhost.:{port}/card")
    )

    message = _send_error(adapter, "hello")

    assert "different origin" in message
    assert not [entry for entry in a2a_server.state["requests"] if entry[0] == "POST"]


def test_agent_card_same_dotted_origin_is_requested_at_the_validated_host(
    a2a_server: ThreadingHTTPServer,
) -> None:
    base = f"http://localhost.:{a2a_server.server_address[1]}"
    a2a_server.state["card"] = {"name": "mock", "url": f"{base}/rpc"}
    adapter = instantiate_target(A2ATargetConfig(name="a2a", agent_card_url=f"{base}/card"))

    assert _send_once(adapter).reply == "hi there"
    hosts = [entry[2].get("Host") for entry in a2a_server.state["requests"] if entry[0] == "POST"]
    assert hosts == [f"localhost.:{a2a_server.server_address[1]}"]


@pytest.mark.parametrize("preferred", [123, "", "  ", None, "GRPC"])
def test_agent_card_requires_an_explicit_jsonrpc_binding(
    a2a_server: ThreadingHTTPServer, preferred: Any
) -> None:
    base = server_endpoint(a2a_server)
    a2a_server.state["card"] = {
        "name": "mock",
        "url": f"{base}/rpc",
        "preferredTransport": preferred,
    }
    adapter = instantiate_target(A2ATargetConfig(name="a2a", agent_card_url=f"{base}/card"))

    message = _send_error(adapter, "hello")

    assert "no JSON-RPC interface" in message
    assert not [entry for entry in a2a_server.state["requests"] if entry[0] == "POST"]


def test_agent_card_blank_interface_transport_is_not_jsonrpc(
    a2a_server: ThreadingHTTPServer,
) -> None:
    base = server_endpoint(a2a_server)
    a2a_server.state["card"] = {
        "name": "mock",
        "url": f"{base}/rest",
        "preferredTransport": "GRPC",
        "additionalInterfaces": [{"url": f"{base}/rpc", "transport": "  "}],
    }
    adapter = instantiate_target(A2ATargetConfig(name="a2a", agent_card_url=f"{base}/card"))

    message = _send_error(adapter, "hello")

    assert "no JSON-RPC interface" in message
    assert not [entry for entry in a2a_server.state["requests"] if entry[0] == "POST"]


def test_context_id_is_replayed_exactly_as_issued(a2a_server: ThreadingHTTPServer) -> None:
    a2a_server.state["pad_context"] = True
    target = _target(server_endpoint(a2a_server))

    async def scenario() -> None:
        try:
            await target.send("hello", session_id="s")
            await target.send("hello", session_id="s")
        finally:
            await target.teardown()

    asyncio.run(scenario())
    assert a2a_server.state["received_contexts"] == [None, "  ctx-1  "]


def test_task_stream_is_not_completed_by_a_later_message(
    a2a_server: ThreadingHTTPServer,
) -> None:
    message = _send_error(
        _target(server_endpoint(a2a_server), stream=True), "stream-task-then-message"
    )
    assert "ended before the task completed" in message


@pytest.mark.parametrize("kind", ["direct", "stream", "card"])
def test_client_build_failure_does_not_leak_proxy_settings(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    for name in ("ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)

    async def no_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network access is forbidden in this test")

    monkeypatch.setattr(httpx2.AsyncClient, "send", no_network)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:notaport/")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:notaport/")
    options: dict[str, Any] = (
        {"agent_card_url": "http://192.0.2.1:9/card"}
        if kind == "card"
        else {"url": "http://192.0.2.1:9/rpc"}
    )
    if kind == "stream":
        options["stream"] = True
    target = instantiate_target(A2ATargetConfig(name="a2a", **options))

    text = _error_traceback(target)

    assert "HTTP client setup failed" in text
    assert "notaport" not in text
