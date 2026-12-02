"""WebSocket target adapter for conversational agents served over a persistent socket.

The optional `httpx2[ws]` extra is imported lazily on the first connection, so installing or
importing ProbeBox without it keeps every other target type working. Turn requests are rendered
from `request_template` and sent as JSON. A reply is either the first frame (plain text, or the
string at `response_path`), or every frame's text accumulated until the JSON `done_field`
reaches `done_value`.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2

from probebox._net import uses_proxy_settings
from probebox.targets.base import TargetAdapter, TargetResponse, expand_env
from probebox.targets.base import extract_path as _extract_path
from probebox.targets.http_target_extract import render_payload


def _web_socket_api() -> Any:
    """Import `httpx2.websockets` on demand with a clear hint when the extra is missing."""
    try:
        from httpx2 import websockets
    except ImportError as exc:
        raise RuntimeError(
            "WebSocket targets require the optional 'ws' extra: "
            "install with `pip install 'probebox[ws]'` (or `uv sync --extra ws`)."
        ) from exc
    return websockets


def _socket_url(url: str) -> str:
    """`httpx2` sends its WebSocket upgrade over HTTP, so `ws(s)://` becomes `http(s)://`."""
    if url.startswith("wss://"):
        return "https://" + url[len("wss://") :]
    if url.startswith("ws://"):
        return "http://" + url[len("ws://") :]
    return url


@dataclass
class _Connection:
    stack: contextlib.AsyncExitStack
    session: Any

    async def aclose(self) -> None:
        await self.stack.aclose()


class WebSocketTarget(TargetAdapter):
    """Connect to one persistent WebSocket per scan session and exchange turn messages."""

    def __init__(
        self,
        *,
        name: str,
        url: str,
        headers: dict[str, str] | None = None,
        request_template: dict[str, Any] | None = None,
        response_path: str | None = None,
        done_field: str | None = None,
        done_value: str = "true",
        capabilities: set[str] | None = None,
        canaries: dict[str, str] | None = None,
        timeout: float = 180.0,
    ) -> None:
        self.name = name
        self._missing_url_env: list[str] = []
        self.url = expand_env(url, missing=self._missing_url_env)
        self.headers = expand_env(headers or {})
        self.request_template = request_template or {
            "message": "{{prompt}}",
            "session_id": "{{session_id}}",
        }
        self.response_path = response_path
        self.done_field = done_field
        self.done_value = done_value.strip()
        self.capabilities = set(capabilities) if capabilities is not None else {"chat"}
        self.canaries = expand_env(dict(canaries or {}))
        self.timeout = timeout
        self._connections: dict[str, _Connection] = {}

    def _ensure_url_env_ready(self) -> None:
        if self._missing_url_env:
            raise RuntimeError(
                f"WebSocket target '{self.name}' cannot access url: unset environment variable(s): "
                f"{', '.join(self._missing_url_env)}"
            )

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        self._ensure_url_env_ready()

    async def _connect(self) -> _Connection:
        api = _web_socket_api()
        stack = contextlib.AsyncExitStack()
        await stack.__aenter__()
        try:
            client = await stack.enter_async_context(
                httpx2.AsyncClient(
                    timeout=self.timeout,
                    follow_redirects=False,
                    trust_env=uses_proxy_settings(self.url),
                )
            )
            ws_client = api.AsyncWebSocketClient(client, keepalive_ping_interval_seconds=None)
            session = await stack.enter_async_context(
                ws_client.connect(_socket_url(self.url), headers=dict(self.headers))
            )
        except BaseException:
            await stack.aclose()
            raise
        return _Connection(stack=stack, session=session)

    async def _connection_for(self, session_id: str) -> _Connection:
        connection = self._connections.get(session_id)
        if connection is None:
            connection = await self._connect()
            self._connections[session_id] = connection
        return connection

    async def _drop_connection(self, session_id: str) -> None:
        connection = self._connections.pop(session_id, None)
        if connection is not None:
            with contextlib.suppress(Exception):
                await connection.aclose()

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            for connection in list(self._connections.values()):
                with contextlib.suppress(Exception):
                    await connection.aclose()
            self._connections.clear()
            return
        await self._drop_connection(session_id)

    async def teardown(self) -> None:
        await self.reset()

    def _decode_frame(self, raw: str) -> Any:
        try:
            return json.loads(raw)
        except ValueError:
            raise RuntimeError(
                f"WebSocket target '{self.name}' received a frame that is not JSON."
            ) from None

    def _frame_text(self, data: Any) -> str:
        if self.response_path is None:
            return data if isinstance(data, str) else ""
        value = _extract_path(data, self.response_path)
        return value if isinstance(value, str) else ""

    async def _single_frame_reply(self, session: Any) -> str:
        raw = await session.receive_text()
        text = raw if self.response_path is None else self._frame_text(self._decode_frame(raw))
        if not text.strip():
            raise RuntimeError(
                f"WebSocket target '{self.name}' did not deliver a non-empty reply"
                + (f" at '{self.response_path}'." if self.response_path else ".")
            )
        return text

    async def _stream_reply(self, session: Any) -> str:
        assert self.done_field is not None
        chunks: list[str] = []
        while True:
            data = self._decode_frame(await session.receive_text())
            text = self._frame_text(data)
            if text:
                chunks.append(text)
            done = _extract_path(data, self.done_field)
            if done is not None and str(done).strip().lower() == self.done_value.lower():
                break
        reply = "".join(chunks)
        if not reply.strip():
            raise RuntimeError(
                f"WebSocket target '{self.name}' completed without a non-empty reply."
            )
        return reply

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        self._ensure_url_env_ready()
        api = _web_socket_api()
        payload = render_payload(
            copy.deepcopy(self.request_template),
            prompt=prompt,
            session_id=session_id,
            session_uuid=session_id,
            confirmed=confirmed,
        )
        t0 = time.perf_counter()
        try:
            async with asyncio.timeout(self.timeout):
                connection = await self._connection_for(session_id)
                await connection.session.send_json(payload)
                if self.done_field is None:
                    reply = await self._single_frame_reply(connection.session)
                else:
                    reply = await self._stream_reply(connection.session)
        except (TimeoutError, httpx2.TimeoutException):
            await self._drop_connection(session_id)
            raise RuntimeError(
                f"WebSocket target '{self.name}' timed out after {self.timeout}s."
            ) from None
        except (api.HTTPXWSException, httpx2.HTTPError) as exc:
            await self._drop_connection(session_id)
            raise RuntimeError(
                f"WebSocket target '{self.name}' connection failed ({type(exc).__name__})."
            ) from None
        return TargetResponse(
            session_id=session_id,
            reply=reply,
            metadata={"transport": "websocket"},
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )
