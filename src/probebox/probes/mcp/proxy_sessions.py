"""Sessions on both sides of the proxy: who is calling, their connections, and the upstream kept for each.

A downstream caller is a `(identity, session)` pair. Each pair gets an upstream MCP session of its own,
so callers never share an upstream connection or subprocess, and one whose exit cannot be confirmed
is never replaced.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import weakref
from collections.abc import Callable, Coroutine, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any

import mcp.types as types
from anyio import AsyncFile
from mcp.shared.message import SessionMessage

from probebox.probes.mcp.proxy_policy import UpstreamServerSpec
from probebox.probes.mcp.proxy_upstream import UpstreamMCPClient

logger = logging.getLogger(__name__)

PoolKey = tuple[str, str]
"""`(downstream identity, downstream session)` of the caller a request came from."""
_PoolCallback = Callable[[PoolKey], Coroutine[Any, Any, None]]

_CURRENT_DOWNSTREAM_IDENTITY: ContextVar[str] = ContextVar("probebox_proxy_identity", default="local-stdio")
_CURRENT_DOWNSTREAM_SESSION: ContextVar[str] = ContextVar("probebox_proxy_session", default="default")


def current_pool_key() -> PoolKey:
    """The downstream `(identity, session)` the current request belongs to."""
    return _CURRENT_DOWNSTREAM_IDENTITY.get(), _CURRENT_DOWNSTREAM_SESSION.get()


@contextmanager
def downstream_scope(identity: str, session_key: str) -> Iterator[None]:
    """Attribute everything awaited inside to downstream `(identity, session)`."""
    identity_token = _CURRENT_DOWNSTREAM_IDENTITY.set(identity)
    session_token = _CURRENT_DOWNSTREAM_SESSION.set(session_key)
    try:
        yield
    finally:
        _CURRENT_DOWNSTREAM_IDENTITY.reset(identity_token)
        _CURRENT_DOWNSTREAM_SESSION.reset(session_token)


_LIST_EXCHANGE: ContextVar[dict[str, Any] | None] = ContextVar("probebox_proxy_list_exchange", default=None)


def current_list_exchange() -> dict[str, Any] | None:
    """The `tools/list` answers held back for the request being answered, when its transport carries
    each request's answer on that request's own response (Streamable-HTTP); None otherwise."""
    return _LIST_EXCHANGE.get()


@contextmanager
def list_exchange_scope(exchange: dict[str, Any]) -> Iterator[None]:
    """Hold back, in `exchange`, the `tools/list` answers prepared for the current downstream request."""
    token = _LIST_EXCHANGE.set(exchange)
    try:
        yield
    finally:
        _LIST_EXCHANGE.reset(token)


class _StdoutWire:
    """A stdio session's write stream, written to `stdout` by the proxy itself.

    The SDK's own stdout writer takes a message off its in-memory stream and gives no word back once it has
    written it. Written here instead, an answer is settled once `stdout` holds it, with the catalog or with
    an error in its place; a write that fails raises before anything is settled.
    """

    def __init__(self, stdout: AsyncFile[str], settle: Callable[[Any, bool], None]) -> None:
        self._stdout, self._settle = stdout, settle
        self._lock = asyncio.Lock()

    async def send(self, item: SessionMessage) -> None:
        payload = item.message.model_dump_json(by_alias=True, exclude_unset=True) + "\n"
        async with self._lock:
            await self._stdout.write(payload)
            await self._stdout.flush()
            message = item.message
            if isinstance(message, types.JSONRPCResponse | types.JSONRPCError):
                self._settle(message.id, isinstance(message, types.JSONRPCResponse))

    async def aclose(self) -> None:
        # A wire that broke is closed all the same: what it could not take was raised by `send` already.
        with contextlib.suppress(OSError):
            await self._stdout.aclose()

    async def __aenter__(self) -> _StdoutWire:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()


class ToolListChangeNotifier:
    """Tracks downstream MCP connections and broadcasts `notifications/tools/list_changed`."""

    def __init__(self) -> None:
        self._sessions: weakref.WeakKeyDictionary[Any, Any] = weakref.WeakKeyDictionary()
        self._lock = asyncio.Lock()

    async def register(self, session: Any) -> None:
        if session is None:
            return
        # Keyed by the connection underneath: a session that reconnects keeps its place.
        async with self._lock:
            self._sessions[getattr(session, "_connection", session)] = session

    async def broadcast_list_changed(self) -> None:
        async with self._lock:
            sessions = list(self._sessions.items())
        stale: list[Any] = []
        for key, session in sessions:
            try:
                await session.send_tool_list_changed()
            except Exception as exc:
                logger.debug("Pruning proxy downstream session on tools/list_changed error: %s", exc)
                stale.append(key)
        if stale:
            async with self._lock:
                for key in stale:
                    self._sessions.pop(key, None)


class UpstreamTeardownError(RuntimeError):
    """An upstream MCP session was not confirmed to have exited.

    What went wrong is never repeated here: it may name a command, a path or a header. It is kept on
    the session's record in the pool for a debugger, and is never chained to an error that is raised,
    because every traceback of a chained exception repeats it, the ASGI server's included. This class
    and its messages are all that reaches a caller, a log, an exit status or a client."""


def _teardown_unconfirmed(count: int) -> UpstreamTeardownError:
    return UpstreamTeardownError(
        f"{count} upstream MCP session(s) could not be confirmed to have exited; none of them is replaced or reused"
    )


def _teardown_refused() -> UpstreamTeardownError:
    return UpstreamTeardownError(
        "the upstream MCP session is closing or was not confirmed to have exited; no replacement is made for it"
    )


class _Closing:
    """A teardown in flight. A second request to close the same session waits for ``done`` and
    takes ``error`` as its own result, rather than reporting a success it cannot know."""

    def __init__(self) -> None:
        self.done = asyncio.Event()
        self.error: UpstreamTeardownError | None = None


class _UpstreamSessionPool:
    """Isolates upstream MCP connections/subprocesses per `(downstream_identity, downstream_session)`.

    A session that is being closed, or whose exit could not be confirmed, is remembered under its
    key for the life of the pool. Its key is never handed a new client, and while it is not known
    to have exited it keeps its place in ``max_sessions``. ``close_all()`` raises again on every
    call while any such session exists, so a later close never reports a clean shutdown over a
    failure an earlier one saw.
    """

    def __init__(
        self,
        spec: UpstreamServerSpec,
        *,
        resolved_command: Sequence[str] | None = None,
        stdio_cwd: Path | None = None,
        on_tools_list_changed: _PoolCallback | None = None,
        on_session_reset: _PoolCallback | None = None,
        max_sessions: int = 16,
    ) -> None:
        self._spec = spec
        self._resolved_command = tuple(resolved_command) if resolved_command is not None else None
        self._stdio_cwd = stdio_cwd
        self._on_tools_list_changed = on_tools_list_changed
        self._on_session_reset = on_session_reset
        self._max_sessions = max_sessions
        self._clients: dict[PoolKey, UpstreamMCPClient] = {}
        self._closing: dict[PoolKey, _Closing] = {}
        self._unconfirmed: dict[PoolKey, UpstreamTeardownError] = {}
        self._lock = asyncio.Lock()

    async def _close(self, key: PoolKey, client: UpstreamMCPClient, closing: _Closing) -> None:
        """Tear one client down and settle its record: a failure is kept under the key and raised
        as the fixed class. A close that is cancelled leaves the session unconfirmed as well."""
        try:
            await client.close()
        except BaseException as exc:
            self._unconfirmed[key] = _teardown_unconfirmed(1)
            self._unconfirmed[key].__cause__ = exc
            closing.error = _teardown_unconfirmed(1)
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise closing.error from None
        finally:
            closing.done.set()

    async def _retire(self, key: PoolKey, client: UpstreamMCPClient) -> None:
        """Take one live client out of the pool and confirm that it has exited. The caller holds
        the lock, so nothing is handed out in between."""
        self._clients.pop(key, None)
        closing = self._closing[key] = _Closing()
        try:
            await self._close(key, client, closing)
        finally:
            self._closing.pop(key, None)

    async def get_client(self, identity: str, session_key: str) -> UpstreamMCPClient:
        key = (identity, session_key)
        evicted_key: PoolKey | None = None
        replaced_stale = False
        async with self._lock:
            if key in self._closing or key in self._unconfirmed:
                raise _teardown_refused()
            existing = self._clients.get(key)
            if existing is not None and existing.connected:
                return existing
            if existing is not None:
                # Confirm old process tree exited before handing off a replacement session.
                await self._retire(key, existing)
                replaced_stale = True
            if len(self._clients) + len(self._closing) + len(self._unconfirmed) >= self._max_sessions:
                if not self._clients:
                    raise UpstreamTeardownError(
                        "every upstream MCP session slot is held by a session that is still closing "
                        "or was not confirmed to have exited; no new upstream session is started"
                    )
                evicted_key = next(iter(self._clients))
                # Confirm evicted process tree exited before creating a new upstream session.
                await self._retire(evicted_key, self._clients[evicted_key])

            async def _notify_cb(k: PoolKey = key) -> None:
                if self._on_tools_list_changed is not None:
                    await self._on_tools_list_changed(k)

            client = UpstreamMCPClient(
                self._spec,
                resolved_command=self._resolved_command,
                stdio_cwd=self._stdio_cwd,
                on_tools_list_changed=_notify_cb,
            )
            await client.connect()
            self._clients[key] = client

        if evicted_key is not None and self._on_session_reset is not None:
            await self._on_session_reset(evicted_key)
        if replaced_stale and self._on_session_reset is not None:
            await self._on_session_reset(key)
        return client

    async def close_session(self, identity: str, session_key: str) -> None:
        key = (identity, session_key)
        async with self._lock:
            client = self._clients.pop(key, None)
            closing = self._closing.get(key)
            if client is not None:
                closing = self._closing[key] = _Closing()
        try:
            if client is not None:
                try:
                    await self._close(key, client, closing)
                finally:
                    async with self._lock:
                        self._closing.pop(key, None)
            elif closing is not None:
                await closing.done.wait()
                if closing.error is not None:
                    raise closing.error
            elif key in self._unconfirmed:
                raise _teardown_unconfirmed(1)  # A later close never confirms what an earlier one could not.
        finally:
            if self._on_session_reset is not None:
                await self._on_session_reset(key)

    async def close_all(self) -> None:
        async with self._lock:
            items = [(key, client, _Closing()) for key, client in self._clients.items()]
            self._clients.clear()
            self._closing.update({key: closing for key, _, closing in items})
        for key, client, closing in items:
            try:
                await self._close(key, client, closing)
            except UpstreamTeardownError:
                pass  # Kept under its key, and raised below with every other such session.
            finally:
                async with self._lock:
                    self._closing.pop(key, None)
                if self._on_session_reset is not None:
                    with contextlib.suppress(Exception):
                        await self._on_session_reset(key)
        # A close that ``close_session()`` or ``get_client()`` began elsewhere may still be running.
        async with self._lock:
            pending = list(self._closing.values())
        for closing in pending:
            await closing.done.wait()
        async with self._lock:
            unconfirmed = dict(self._unconfirmed)
        if unconfirmed:
            raise _teardown_unconfirmed(len(unconfirmed))
