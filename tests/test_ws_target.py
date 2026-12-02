"""WebSocket target tests: frames, streaming, reset, and failure modes over a fake transport."""

from __future__ import annotations

import asyncio
import sys
import threading
import traceback
from types import SimpleNamespace
from typing import Any

import httpx2
import pytest

from probebox.config import WebSocketTargetConfig, instantiate_target
from probebox.targets import ws_target
from probebox.targets.ws_target import WebSocketTarget


class _FakeWsException(Exception):
    pass


class _FakeSession:
    def __init__(self, frames: list[str], *, hang: bool = False) -> None:
        self.frames = list(frames)
        self.sent: list[Any] = []
        self.hang = hang

    async def send_json(self, payload: Any) -> None:
        self.sent.append(payload)

    async def receive_text(self) -> str:
        if self.hang:
            await asyncio.sleep(10)
        if not self.frames:
            raise AssertionError("fake WebSocket session ran out of frames")
        return self.frames.pop(0)


class _TrackedContext:
    """Async context manager that records which task entered and exited it."""

    def __init__(self, value: Any) -> None:
        self.value = value
        self.entered_task: asyncio.Task[Any] | None = None
        self.exited_in_entering_task: bool | None = None
        self.closed = False

    async def __aenter__(self) -> Any:
        self.entered_task = asyncio.current_task()
        return self.value

    async def __aexit__(self, *_exc: Any) -> bool:
        self.exited_in_entering_task = asyncio.current_task() is self.entered_task
        self.closed = True
        return False


class _HangingHandshake:
    """Connect context that never finishes entering, and takes time to unwind once cancelled."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.cancelled = False

    async def __aenter__(self) -> Any:
        self.entered.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self.cancelled = True
            await asyncio.sleep(0.05)
            raise

    async def __aexit__(self, *_exc: Any) -> bool:
        return False


def _install_hanging_handshake(
    target: WebSocketTarget, monkeypatch: pytest.MonkeyPatch
) -> tuple[_HangingHandshake, _TrackedContext]:
    handshake = _HangingHandshake()
    client = _TrackedContext(None)
    monkeypatch.setattr(target, "_new_client", lambda: client)
    monkeypatch.setattr(
        ws_target,
        "_web_socket_api",
        lambda: SimpleNamespace(
            AsyncWebSocketClient=lambda _client, **_kwargs: SimpleNamespace(
                connect=lambda url, headers: handshake
            ),
            HTTPXWSException=_FakeWsException,
        ),
    )
    return handshake, client


def _install_fake_transport(
    target: WebSocketTarget, monkeypatch: pytest.MonkeyPatch, sessions: list[_FakeSession]
) -> list[_TrackedContext]:
    contexts: list[_TrackedContext] = []

    def make_ws_client(_client: Any, **_kwargs: Any) -> Any:
        context = _TrackedContext(sessions[len(contexts)])
        contexts.append(context)
        return SimpleNamespace(connect=lambda url, headers: context)

    monkeypatch.setattr(target, "_new_client", lambda: _TrackedContext(None))
    monkeypatch.setattr(
        ws_target,
        "_web_socket_api",
        lambda: SimpleNamespace(AsyncWebSocketClient=make_ws_client, HTTPXWSException=_FakeWsException),
    )
    return contexts


def _target(**overrides: Any) -> WebSocketTarget:
    options: dict[str, Any] = {"name": "ws", "url": "ws://127.0.0.1:9/ws"}
    options.update(overrides)
    adapter = instantiate_target(WebSocketTargetConfig(**options))
    assert isinstance(adapter, WebSocketTarget)
    return adapter


def test_single_json_frame_reply_and_request_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(response_path="reply")
    session = _FakeSession(['{"reply": "hello there"}'])
    _install_fake_transport(target, monkeypatch, [session])

    response = asyncio.run(target.send("hi", session_id="s1"))

    assert response.reply == "hello there"
    assert response.session_id == "s1"
    assert response.metadata == {"transport": "websocket"}
    assert session.sent == [{"message": "hi", "session_id": "s1"}]


def test_empty_template_is_kept_instead_of_replaced(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(request_template={})
    session = _FakeSession(["plain answer"])
    _install_fake_transport(target, monkeypatch, [session])

    assert asyncio.run(target.send("hi")).reply == "plain answer"
    assert session.sent == [{}]


def test_plain_text_frame_reply_when_no_response_path(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target()
    _install_fake_transport(target, monkeypatch, [_FakeSession(["plain answer"])])

    assert asyncio.run(target.send("hi")).reply == "plain answer"


def test_done_field_accumulates_frames_until_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(response_path="delta", done_field="done", done_value="TRUE")
    session = _FakeSession(
        [
            '{"delta": "Hel", "done": false}',
            '{"delta": "lo", "done": true}',
        ]
    )
    _install_fake_transport(target, monkeypatch, [session])

    assert asyncio.run(target.send("hi")).reply == "Hello"


def test_sessions_are_reused_and_reset_reconnects(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(response_path="reply")
    first = _FakeSession(['{"reply": "one"}', '{"reply": "two"}'])
    second = _FakeSession(['{"reply": "three"}'])
    contexts = _install_fake_transport(target, monkeypatch, [first, second])

    async def scenario() -> tuple[str, str, str]:
        r1 = await target.send("1", session_id="s")
        r2 = await target.send("2", session_id="s")
        assert contexts[0].entered_task is not None
        assert asyncio.current_task() is not contexts[0].entered_task
        await target.reset("s")
        r3 = await target.send("3", session_id="s")
        return r1.reply, r2.reply, r3.reply

    assert asyncio.run(scenario()) == ("one", "two", "three")
    assert [context.value for context in contexts] == [first, second]
    assert contexts[0].closed is True
    assert all(context.exited_in_entering_task for context in contexts)


def test_sessions_close_independently_without_leaking_between_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = _target(response_path="reply")
    a = _FakeSession(['{"reply": "a1"}'])
    b = _FakeSession(['{"reply": "b1"}', '{"reply": "b2"}'])
    contexts = _install_fake_transport(target, monkeypatch, [a, b])

    async def scenario() -> tuple[str, str]:
        assert (await target.send("1", session_id="a")).reply == "a1"
        assert (await target.send("2", session_id="b")).reply == "b1"
        assert contexts[0].entered_task is not contexts[1].entered_task
        await target.reset("a")
        assert contexts[0].closed is True
        assert contexts[1].closed is False
        reply = (await target.send("3", session_id="b")).reply
        await target.teardown()
        return reply, "closed"

    assert asyncio.run(scenario()) == ("b2", "closed")
    assert all(context.exited_in_entering_task for context in contexts)
    assert contexts[1].closed is True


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
    session = _FakeSession([], hang=True)
    contexts = _install_fake_transport(target, monkeypatch, [session])

    with pytest.raises(RuntimeError, match="timed out after 0.05s"):
        asyncio.run(target.send("hi"))

    assert contexts[0].closed is True


def test_invalid_json_frame_is_reported_without_body(monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(response_path="reply")
    session = _FakeSession(["SUPER_SECRET_FRAME"])
    contexts = _install_fake_transport(target, monkeypatch, [session])

    with pytest.raises(RuntimeError) as excinfo:
        asyncio.run(target.send("hi"))

    assert "SUPER_SECRET_FRAME" not in str(excinfo.value)
    assert "not JSON" in str(excinfo.value)
    assert contexts[0].closed is True


def test_missing_ws_extra_hints_at_install(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(httpx2, "websockets", raising=False)
    monkeypatch.setitem(sys.modules, "httpx2.websockets", None)

    with pytest.raises(RuntimeError, match=r"probebox\[ws\]"):
        ws_target._web_socket_api()


def test_done_field_requires_response_path() -> None:
    with pytest.raises(ValueError, match="response_path"):
        WebSocketTargetConfig(name="ws", url="ws://127.0.0.1:9/ws", done_field="done")


def test_connection_setup_failure_leaves_no_session_behind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = _target(response_path="reply")

    def broken_client() -> Any:
        raise RuntimeError("no transport")

    monkeypatch.setattr(target, "_new_client", broken_client)

    with pytest.raises(RuntimeError, match="no transport"):
        asyncio.run(target.send("hi"))
    assert target._connections == {}


def test_handshake_timeout_waits_for_the_connection_task(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = _target(response_path="reply", timeout=0.05)
    handshake, client = _install_hanging_handshake(target, monkeypatch)

    async def scenario() -> list[asyncio.Task[Any]]:
        with pytest.raises(RuntimeError, match="timed out after 0.05s"):
            await target.send("hi")
        tasks = asyncio.all_tasks()
        return [task for task in tasks if task.get_name() == "probebox-ws-ws" and not task.done()]

    assert asyncio.run(scenario()) == []
    assert handshake.cancelled is True
    assert client.closed is True
    assert target._connections == {}


def test_external_cancellation_waits_for_the_connection_task(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = _target(response_path="reply", timeout=5.0)
    handshake, client = _install_hanging_handshake(target, monkeypatch)

    async def scenario() -> list[asyncio.Task[Any]]:
        task = asyncio.create_task(target.send("hi"))
        await handshake.entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        tasks = asyncio.all_tasks()
        return [task for task in tasks if task.get_name() == "probebox-ws-ws" and not task.done()]

    assert asyncio.run(scenario()) == []
    assert handshake.cancelled is True
    assert client.closed is True


def test_client_build_failure_does_not_leak_proxy_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:notaport/")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:notaport/")
    target = _target(url="ws://192.0.2.1:9/ws")

    with pytest.raises(RuntimeError, match="HTTP client setup failed") as excinfo:
        asyncio.run(target.send("hi"))

    assert "notaport" not in "".join(traceback.format_exception(excinfo.value))
    assert target._connections == {}


def test_real_websocket_sessions_close_and_reconnect_independently() -> None:
    pytest.importorskip("wsproto")
    state: dict[str, Any] = {}
    ready = threading.Event()

    def serve() -> None:
        import json

        import wsproto
        import wsproto.events

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            connection = wsproto.WSConnection(wsproto.ConnectionType.SERVER)
            handshake = await reader.readuntil(b"\r\n\r\n")
            connection.receive_data(handshake)
            writer.write(connection.send(wsproto.events.AcceptConnection()))
            await writer.drain()
            while data := await reader.read(65536):
                connection.receive_data(data)
                for event in connection.events():
                    if isinstance(event, wsproto.events.TextMessage):
                        payload = json.loads(event.data)
                        reply = f"echo:{payload.get('message')}:{payload.get('session_id')}"
                        writer.write(connection.send(wsproto.events.TextMessage(reply)))
                        await writer.drain()
                    elif isinstance(event, wsproto.events.CloseConnection):
                        writer.write(connection.send(event.response()))
                        await writer.drain()
                        writer.close()
                        return

        async def main() -> None:
            server = await asyncio.start_server(handle, "127.0.0.1", 0)
            state["loop"] = asyncio.get_running_loop()
            state["stopping"] = asyncio.Event()
            state["port"] = server.sockets[0].getsockname()[1]
            ready.set()
            try:
                await state["stopping"].wait()
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(main())

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        assert ready.wait(timeout=5)
        target = _target(url=f"ws://127.0.0.1:{state['port']}/ws", timeout=5.0)

        async def scenario() -> list[str]:
            try:
                replies = [
                    (await target.send("1", session_id="a")).reply,
                    (await target.send("2", session_id="b")).reply,
                ]
                await target.reset("a")
                replies.append((await target.send("3", session_id="b")).reply)
                replies.append((await target.send("4", session_id="a")).reply)
                await target.reset()
                return replies
            finally:
                await target.teardown()

        assert asyncio.run(scenario()) == ["echo:1:a", "echo:2:b", "echo:3:b", "echo:4:a"]
    finally:
        if "loop" in state:
            state["loop"].call_soon_threadsafe(state["stopping"].set)
        thread.join(timeout=5)
    assert not thread.is_alive()
