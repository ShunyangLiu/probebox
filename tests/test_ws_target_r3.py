"""R3 regressions for WebSocket build isolation and cleanup cancellation."""

from __future__ import annotations

import asyncio
import traceback
from types import SimpleNamespace
from typing import Any

import httpx2
import pytest

from probebox.config import WebSocketTargetConfig, instantiate_target
from probebox.targets import ws_target
from probebox.targets.ws_target import WebSocketTarget

MARKER = "r3_marker"


class _FakeWsException(Exception):
    pass


class _SlowCleanupClient:
    """An entered client whose exit takes long enough for a caller cancellation to land."""

    def __init__(self) -> None:
        self.cleanup_started = asyncio.Event()
        self.closed = False

    async def __aenter__(self) -> Any:
        return None

    async def __aexit__(self, *_exc: Any) -> bool:
        self.cleanup_started.set()
        await asyncio.sleep(0.1)
        self.closed = True
        return False


class _FailingHandshake:
    async def __aenter__(self) -> Any:
        raise _FakeWsException("handshake refused")

    async def __aexit__(self, *_exc: Any) -> bool:
        return False


def _target(**overrides: Any) -> WebSocketTarget:
    options: dict[str, Any] = {"name": "ws", "url": "ws://127.0.0.1:9/ws"}
    options.update(overrides)
    adapter = instantiate_target(WebSocketTargetConfig(**options))
    assert isinstance(adapter, WebSocketTarget)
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


def _install_fake_api(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand in for `httpx2.websockets`, which only the optional `ws` extra provides.

    No socket is ever opened here: building the HTTP client fails before that point.
    """
    monkeypatch.setattr(
        ws_target,
        "_web_socket_api",
        lambda: SimpleNamespace(
            AsyncWebSocketClient=lambda _client, **_kwargs: None,
            HTTPXWSException=_FakeWsException,
        ),
    )


def test_client_build_oserror_does_not_leak_tls_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _isolate_environment(monkeypatch)
    _install_fake_api(monkeypatch)
    blocker = tmp_path / f"{MARKER}-not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("SSL_CERT_FILE", str(blocker / "ca.pem"))
    target = _target(url="ws://192.0.2.1:9/ws")

    with pytest.raises(RuntimeError, match="HTTP client setup failed") as excinfo:
        asyncio.run(target.send("hi"))

    assert MARKER not in "".join(traceback.format_exception(excinfo.value))
    assert target._connections == {}


def test_client_build_failure_does_not_leak_proxy_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_environment(monkeypatch)
    _install_fake_api(monkeypatch)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:notaport/")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:notaport/")
    target = _target(url="ws://192.0.2.1:9/ws")

    with pytest.raises(RuntimeError, match="HTTP client setup failed") as excinfo:
        asyncio.run(target.send("hi"))

    assert "notaport" not in "".join(traceback.format_exception(excinfo.value))
    assert target._connections == {}


def test_cancel_during_cleanup_after_failed_handshake_is_propagated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = _target(response_path="reply", timeout=5.0)
    client = _SlowCleanupClient()
    monkeypatch.setattr(target, "_new_client", lambda: client)
    monkeypatch.setattr(
        ws_target,
        "_web_socket_api",
        lambda: SimpleNamespace(
            AsyncWebSocketClient=lambda _client, **_kwargs: SimpleNamespace(
                connect=lambda url, headers: _FailingHandshake()
            ),
            HTTPXWSException=_FakeWsException,
        ),
    )

    async def scenario() -> list[asyncio.Task[Any]]:
        task = asyncio.create_task(target.send("hi"))
        await client.cleanup_started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return [
            pending
            for pending in asyncio.all_tasks()
            if pending.get_name() == "probebox-ws-ws" and not pending.done()
        ]

    assert asyncio.run(scenario()) == []
    assert client.closed is True
    assert target._connections == {}
