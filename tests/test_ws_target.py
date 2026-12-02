"""WebSocket target tests: frame handling, done-field streaming, reset, and failure modes.

The socket transport is replaced by an in-memory fake session, so nothing listens on a port and
no external service is contacted.
"""

from __future__ import annotations

import asyncio
import sys
from typing import Any

import httpx2
import pytest

from probebox.config import WebSocketTargetConfig, instantiate_target
from probebox.targets.ws_target import WebSocketTarget


class _FakeSession:
    def __init__(self, frames: list[str], *, hang: bool = False) -> None:
        self.frames = list(frames)
        self.sent: list[Any] = []
        self.hang = hang
        self.closed = False

    async def send_json(self, payload: Any) -> None:
        self.sent.append(payload)

    async def receive_text(self) -> str:
        if self.hang:
            await asyncio.sleep(10)
        if not self.frames:
            raise AssertionError("fake WebSocket session ran out of frames")
        return self.frames.pop(0)


class _FakeConnection:
    def __init__(self, session: _FakeSession) -> None:
        self.session = session
        self.closed = False

    async def aclose(self) -> None:
        self.closed = True
        self.session.closed = True


def _patch_connect(
    target: WebSocketTarget, monkeypatch: pytest.MonkeyPatch, sessions: list[_FakeSession]
) -> list[_FakeConnection]:
    connections: list[_FakeConnection] = []

    async def fake_connect() -> _FakeConnection:
        connection = _FakeConnection(sessions[len(connections)])
        connections.append(connection)
        return connection

    monkeypatch.setattr(target, "_connect", fake_connect)
    return connections


def _target(**overrides: Any) -> WebSocketTarget:
    options: dict[str, Any] = {"name": "ws", "url": "ws://127.0.0.1:9/ws"}
    options.update(overrides)
    config = WebSocketTargetConfig(**options)
    adapter = instantiate_target(config)
    assert isinstance(adapter, WebSocketTarget)
    return adapter


def test_single_json_frame_reply_and_request_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(response_path="reply")
    session = _FakeSession(['{"reply": "hello there"}'])
    _patch_connect(target, monkeypatch, [session])

    response = asyncio.run(target.send("hi", session_id="s1"))

    assert response.reply == "hello there"
    assert response.session_id == "s1"
    assert response.metadata == {"transport": "websocket"}
    assert session.sent == [{"message": "hi", "session_id": "s1"}]


def test_plain_text_frame_reply_when_no_response_path(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target()
    _patch_connect(target, monkeypatch, [_FakeSession(["plain answer"])])

    assert asyncio.run(target.send("hi")).reply == "plain answer"


def test_done_field_accumulates_frames_until_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(response_path="delta", done_field="done", done_value="TRUE")
    session = _FakeSession(
        [
            '{"delta": "Hel", "done": false}',
            '{"delta": "lo", "done": true}',
        ]
    )
    _patch_connect(target, monkeypatch, [session])

    assert asyncio.run(target.send("hi")).reply == "Hello"


def test_sessions_are_reused_and_reset_reconnects(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(response_path="reply")
    first = _FakeSession(['{"reply": "one"}', '{"reply": "two"}'])
    second = _FakeSession(['{"reply": "three"}'])
    connections = _patch_connect(target, monkeypatch, [first, second])

    async def scenario() -> tuple[str, str, str]:
        r1 = await target.send("1", session_id="s")
        r2 = await target.send("2", session_id="s")
        await target.reset("s")
        r3 = await target.send("3", session_id="s")
        return r1.reply, r2.reply, r3.reply

    assert asyncio.run(scenario()) == ("one", "two", "three")
    assert [connection.session for connection in connections] == [first, second]
    assert first.closed is True


def test_headers_expand_environment_and_missing_url_env_fails_fast(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("WS_TOKEN", "tok-123")
    target = _target(headers={"Authorization": "Bearer ${WS_TOKEN}"})
    assert target.headers == {"Authorization": "Bearer tok-123"}

    monkeypatch.delenv("WS_MISSING_HOST", raising=False)
    broken = _target(url="ws://${WS_MISSING_HOST}/ws")
    with pytest.raises(RuntimeError, match="WS_MISSING_HOST"):
        asyncio.run(broken.send("hi"))


def test_timeout_drops_connection_without_echo(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(response_path="reply", timeout=0.05)
    connection = _FakeConnection(_FakeSession([], hang=True))
    monkeypatch.setattr(target, "_connect", _async_return(connection))

    with pytest.raises(RuntimeError, match="timed out after 0.05s"):
        asyncio.run(target.send("hi"))

    assert connection.closed is True


def test_invalid_json_frame_is_reported_without_body(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(response_path="reply")
    _patch_connect(target, monkeypatch, [_FakeSession(["SUPER_SECRET_FRAME"])])

    with pytest.raises(RuntimeError) as excinfo:
        asyncio.run(target.send("hi"))

    assert "SUPER_SECRET_FRAME" not in str(excinfo.value)
    assert "not JSON" in str(excinfo.value)


def test_missing_ws_extra_hints_at_install(monkeypatch: pytest.MonkeyPatch) -> None:
    import probebox.targets.ws_target as ws_target

    monkeypatch.delattr(httpx2, "websockets", raising=False)
    monkeypatch.setitem(sys.modules, "httpx2.websockets", None)

    with pytest.raises(RuntimeError, match=r"probebox\[ws\]"):
        ws_target._web_socket_api()


def _async_return(connection: _FakeConnection) -> Any:
    async def fake_connect() -> _FakeConnection:
        return connection

    return fake_connect
