"""R3 regressions: A2A client-build isolation, transport origins, and stream classification."""

from __future__ import annotations

import asyncio
import traceback
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from typing import Any

import httpx2
import pytest

from a2a_mock import serve, server_endpoint
from probebox.config import A2ATargetConfig, instantiate_target
from probebox.targets.a2a_target import A2ATarget

MARKER = "r3_marker"


@pytest.fixture()
def a2a_server() -> Iterator[ThreadingHTTPServer]:
    with serve() as server:
        yield server


def _target(base: str, **overrides: Any) -> A2ATarget:
    adapter = instantiate_target(A2ATargetConfig(name="a2a", url=f"{base}/rpc", **overrides))
    assert isinstance(adapter, A2ATarget)
    return adapter


def _isolate_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """No inherited proxy or TLS setting may decide what these tests exercise."""
    for name in (
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy",
        "SSL_CERT_FILE", "SSL_CERT_DIR",
    ):
        monkeypatch.delenv(name, raising=False)

    async def no_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network access is forbidden in this test")

    monkeypatch.setattr(httpx2.AsyncClient, "send", no_network)


def _error_text(adapter: A2ATarget, prompt: str = "hello") -> str:
    async def scenario() -> None:
        try:
            await adapter.send(prompt)
        finally:
            await adapter.teardown()

    try:
        asyncio.run(scenario())
    except RuntimeError as exc:
        return "".join(traceback.format_exception(exc))
    raise AssertionError("expected the A2A turn to fail")


@pytest.mark.parametrize("kind", ["direct", "stream", "card"])
def test_client_build_oserror_does_not_leak_tls_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, kind: str
) -> None:
    _isolate_environment(monkeypatch)
    blocker = tmp_path / f"{MARKER}-not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("SSL_CERT_FILE", str(blocker / "ca.pem"))

    options: dict[str, Any] = (
        {"agent_card_url": "http://192.0.2.1:9/card"}
        if kind == "card"
        else {"url": "http://192.0.2.1:9/rpc"}
    )
    if kind == "stream":
        options["stream"] = True
    adapter = instantiate_target(A2ATargetConfig(name="a2a", **options))

    text = _error_text(adapter)

    assert "HTTP client setup failed" in text
    assert MARKER not in text


@pytest.mark.parametrize("stream", [False, True])
def test_idna_host_in_declared_url_is_reported_without_echo(
    monkeypatch: pytest.MonkeyPatch, stream: bool
) -> None:
    _isolate_environment(monkeypatch)
    adapter = instantiate_target(
        A2ATargetConfig(name="a2a", url=f"http://{MARKER}.xn--p1ai/rpc", stream=stream)
    )

    text = _error_text(adapter)

    assert "invalid url" in text
    assert MARKER not in text
    assert "xn--" not in text


def test_agent_card_endpoint_with_undecodable_host_is_not_echoed(
    a2a_server: ThreadingHTTPServer,
) -> None:
    base = server_endpoint(a2a_server)
    a2a_server.state["card"] = {"name": "mock", "url": f"http://{MARKER}.xn--p1ai/rpc"}
    adapter = instantiate_target(A2ATargetConfig(name="a2a", agent_card_url=f"{base}/card"))

    text = _error_text(adapter)

    assert "different origin" in text
    assert MARKER not in text
    assert "xn--" not in text


def test_whitespace_only_context_id_is_replayed(a2a_server: ThreadingHTTPServer) -> None:
    a2a_server.state["blank_context"] = True
    target = _target(server_endpoint(a2a_server))

    async def scenario() -> None:
        try:
            await target.send("hello", session_id="s")
            await target.send("hello", session_id="s")
        finally:
            await target.teardown()

    asyncio.run(scenario())
    assert a2a_server.state["received_contexts"] == [None, "   "]


def test_kindless_task_snapshot_prevents_message_from_completing(
    a2a_server: ThreadingHTTPServer,
) -> None:
    text = _error_text(
        _target(server_endpoint(a2a_server), stream=True),
        prompt="stream-compat-task-then-message",
    )

    assert "ended before the task completed" in text


def test_kindless_completion_keeps_streamed_artifacts(
    a2a_server: ThreadingHTTPServer,
) -> None:
    target = _target(server_endpoint(a2a_server), stream=True)

    async def scenario() -> str:
        try:
            return (await target.send("stream-artifact-then-compat-status", session_id="s")).reply
        finally:
            await target.teardown()

    assert asyncio.run(scenario()) == "done"


def test_message_without_parts_does_not_complete_the_stream(
    a2a_server: ThreadingHTTPServer,
) -> None:
    text = _error_text(
        _target(server_endpoint(a2a_server), stream=True),
        prompt="stream-parts-then-malformed-message",
    )

    assert "task ended in state 'failed'" in text


def test_standalone_message_with_task_id_is_a_complete_reply(
    a2a_server: ThreadingHTTPServer,
) -> None:
    target = _target(server_endpoint(a2a_server), stream=True)

    async def scenario() -> str:
        try:
            return (await target.send("stream-message-with-taskid", session_id="s")).reply
        finally:
            await target.teardown()

    assert asyncio.run(scenario()) == "direct reply"


def test_ignored_message_does_not_replace_the_task_context(
    a2a_server: ThreadingHTTPServer,
) -> None:
    target = _target(server_endpoint(a2a_server), stream=True)

    async def scenario() -> tuple[str, str]:
        try:
            first = await target.send("stream-task-ignores-message", session_id="s")
            second = await target.send("hello", session_id="s")
            return first.reply, second.reply
        finally:
            await target.teardown()

    assert asyncio.run(scenario()) == ("done", "Hello")
    assert a2a_server.state["received_contexts"] == [None, "ctx-1"]
