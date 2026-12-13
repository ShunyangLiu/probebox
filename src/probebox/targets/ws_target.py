"""WebSocket target adapter for conversational agents served over a persistent socket.

The optional `httpx2[ws]` extra is imported lazily on the first connection, so installing or
importing ProbeBox without it keeps every other target type working. Turn requests are rendered
from `request_template` and sent as JSON. A reply is either the first frame (plain text, or the
string at `response_path`), or every frame's text accumulated until the JSON `done_field`
reaches `done_value`.

Each session's socket is entered, used, and exited by one dedicated task: `httpx2` (anyio)
cancel scopes must be exited by the task that entered them, so turns and closes are queued to
that task instead of running on whichever caller happens to be sending.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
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


class _Connection:
    """One persistent socket, opened and closed inside its own task."""

    def __init__(self, target: WebSocketTarget) -> None:
        self._target = target
        self._ready: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._jobs: asyncio.Queue[tuple[Any, asyncio.Future[str]]] = asyncio.Queue()
        self._pending: asyncio.Future[str] | None = None
        self._task = asyncio.create_task(
            self._run(), name=f"probebox-ws-{target.name}"
        )

    async def _run(self) -> None:
        stack = contextlib.AsyncExitStack()
        try:
            await stack.__aenter__()
            client = await stack.enter_async_context(self._target._new_client())
            api = _web_socket_api()
            ws_client = api.AsyncWebSocketClient(client, keepalive_ping_interval_seconds=None)
            session = await stack.enter_async_context(
                ws_client.connect(_socket_url(self._target.url), headers=dict(self._target.headers))
            )
            self._ready.set_result(None)
            while True:
                payload, future = await self._jobs.get()
                self._pending = future
                future.set_result(await self._target._exchange(session, payload))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not self._ready.done():
                self._ready.set_exception(exc)
            elif self._pending is not None and not self._pending.done():
                self._pending.set_exception(exc)
        finally:
            self._pending = None
            with contextlib.suppress(Exception):
                await stack.aclose()

    async def ready(self) -> None:
        await self._ready

    async def turn(self, payload: Any) -> str:
        await self._ready
        if self._task.done():
            raise RuntimeError(f"WebSocket target '{self._target.name}' connection closed.")
        future: asyncio.Future[str] = asyncio.get_running_loop().create_future()
        await self._jobs.put((payload, future))
        return await future

    async def aclose(self) -> None:
        """Stop the connection task and wait for its cleanup to finish.

        A task that is already unwinding after a failed handshake is in its own cleanup; it is
        awaited rather than cancelled again, so that cleanup is not interrupted half-way. The
        wait is shielded: a caller cancelling mid-cleanup must neither abort that cleanup nor be
        swallowed, so it is re-raised once the connection task has finished.
        """
        failed = self._ready.done() and not self._ready.cancelled() and self._ready.exception() is not None
        if not failed:
            if not self._task.done():
                self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            return
        cancelled = False
        while not self._task.done():
            try:
                await asyncio.shield(self._task)
            except asyncio.CancelledError:
                cancelled = True
        if cancelled:
            raise asyncio.CancelledError


class WebSocketTarget(TargetAdapter):
    """Connect to one persistent WebSocket per scan session and exchange turn messages."""

    # Every session has a socket, a task and a queue of its own.
    concurrent_turns = True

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
        self.request_template = request_template if request_template is not None else {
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

    def _new_client(self) -> httpx2.AsyncClient:
        try:
            return httpx2.AsyncClient(
                timeout=self.timeout,
                follow_redirects=False,
                trust_env=uses_proxy_settings(self.url),
            )
        except (httpx2.InvalidURL, ValueError, OSError):
            # Environment settings are operator input (proxy variables, `SSL_CERT_FILE`);
            # their error text names them.
            raise RuntimeError(f"WebSocket target '{self.name}' HTTP client setup failed.") from None

    async def _connect(self) -> _Connection:
        connection = _Connection(self)
        try:
            await connection.ready()
        except BaseException:
            # A timeout or cancellation here must not return before the half-open connection
            # has run its cleanup; otherwise its task outlives teardown.
            await connection.aclose()
            raise
        return connection

    async def _connection_for(self, session_id: str) -> _Connection:
        connection = self._connections.get(session_id)
        if connection is None:
            connection = await self._connect()
            self._connections[session_id] = connection
        return connection

    async def _drop_connection(self, session_id: str) -> None:
        connection = self._connections.pop(session_id, None)
        if connection is not None:
            await connection.aclose()

    async def close_session(self, session_id: str) -> None:
        await self._drop_connection(session_id)

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            connections = list(self._connections.values())
            self._connections.clear()
            for connection in connections:
                await connection.aclose()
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

    async def _exchange(self, session: Any, payload: Any) -> str:
        await session.send_json(payload)
        if self.done_field is None:
            return await self._single_frame_reply(session)
        return await self._stream_reply(session)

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
            self.request_template,
            prompt=prompt,
            session_id=session_id,
            session_uuid=session_id,
            confirmed=confirmed,
        )
        t0 = time.perf_counter()
        try:
            async with asyncio.timeout(self.timeout):
                connection = await self._connection_for(session_id)
                reply = await connection.turn(payload)
        except asyncio.CancelledError:
            await self._drop_connection(session_id)
            raise
        except TimeoutError:
            await self._drop_connection(session_id)
            raise RuntimeError(
                f"WebSocket target '{self.name}' timed out after {self.timeout}s."
            ) from None
        except httpx2.InvalidURL:
            await self._drop_connection(session_id)
            raise RuntimeError(
                f"WebSocket target '{self.name}' has an invalid url."
            ) from None
        except (api.HTTPXWSException, httpx2.HTTPError) as exc:
            await self._drop_connection(session_id)
            raise RuntimeError(
                f"WebSocket target '{self.name}' connection failed ({type(exc).__name__})."
            ) from None
        except RuntimeError:
            await self._drop_connection(session_id)
            raise
        return TargetResponse(
            session_id=session_id,
            reply=reply,
            metadata={"transport": "websocket"},
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )
