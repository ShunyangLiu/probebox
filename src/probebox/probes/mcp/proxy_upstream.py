"""One managed connection to the upstream MCP server (stdio, Streamable-HTTP, or SSE)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import sys
from collections.abc import AsyncIterator, Callable, Coroutine, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
import httpx2
import mcp.types as types
from anyio.streams.text import TextReceiveStream
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.message import SessionMessage

from probebox.probes.mcp.proxy_policy import (
    UpstreamServerSpec,
    resolve_upstream_command,
)
from probebox.probes.mcp.proxy_policy import (
    _expand_strict_env as _expand_strict,
)
from probebox.utils import (
    ProcessTree,
    adopt_tree,
    discard_tree_job,
    new_tree_job,
    terminate_process_group,
    tree_spawn_options,
)

logger = logging.getLogger(__name__)

_SAFE_BASE_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "SystemRoot", "PATHEXT")


def _build_minimal_stdio_env(spec: UpstreamServerSpec) -> dict[str, str]:
    """Construct a minimal, explicit environment for an upstream stdio MCP child process."""
    env: dict[str, str] = {key: os.environ[key] for key in _SAFE_BASE_ENV_KEYS if key in os.environ}
    env |= {key: os.environ[key] for key in spec.env_allowlist if key in os.environ}
    env |= {key: _expand_strict(raw, context=f"upstream.env[{key}]") for key, raw in spec.env.items()}
    return env


def _expand_upstream_headers(spec: UpstreamServerSpec) -> dict[str, str]:
    """Expand independent upstream HTTP headers (never inheriting downstream Authorization/Cookie)."""
    return {k: _expand_strict(v, context=f"upstream.headers[{k}]") for k, v in spec.headers.items()}


def _http_client_factory(spec: UpstreamServerSpec) -> Callable[..., httpx2.AsyncClient]:
    """Build upstream HTTP clients that follow no redirect, read no proxy settings from the environment,
    and wait no longer than the upstream's own timeouts."""
    default_timeout = httpx2.Timeout(
        connect=spec.startup_timeout, read=max(spec.request_timeout, 60.0),
        write=spec.request_timeout, pool=spec.startup_timeout,
    )

    def factory(
        headers: dict[str, str] | None = None, timeout: httpx2.Timeout | None = None, auth: httpx2.Auth | None = None,
    ) -> httpx2.AsyncClient:
        options: dict[str, Any] = {"timeout": timeout or default_timeout, "follow_redirects": False, "trust_env": False}
        if headers is not None:
            options["headers"] = headers
        if auth is not None:
            options["auth"] = auth
        return httpx2.AsyncClient(**options)

    return factory


@asynccontextmanager
async def _reaping_stdio_client(
    server: StdioServerParameters,
    *,
    errlog: Any = sys.stderr,
) -> AsyncIterator[tuple[Any, Any]]:
    """Stdio MCP client that ALWAYS reaps the entire process tree (including grandchildren).

    The library's own client only ends the direct child. Here the upstream is started in a tree
    of its own on every platform: a session and process group on POSIX, a job on Windows.
    """
    read_stream_writer, read_stream = anyio.create_memory_object_stream[SessionMessage | Exception](0)
    write_stream, write_stream_reader = anyio.create_memory_object_stream[SessionMessage](0)
    # The tree's job exists before the process does: on Windows the upstream is created
    # suspended, and one that could not be given a job is never created at all.
    job = new_tree_job()
    try:
        process = await anyio.open_process(
            [server.command, *server.args], env=server.env, cwd=server.cwd, stderr=errlog, **tree_spawn_options()
        )
    except BaseException:
        discard_tree_job(job)
        raise
    try:
        tree: ProcessTree | None = adopt_tree(process, job)
    except BaseException:
        # The upstream was ended because it could not be bound to a tree; reap it too.
        with contextlib.suppress(Exception):
            await process.aclose()
        raise

    async def _stdout_reader() -> None:
        assert process.stdout is not None
        stdout = TextReceiveStream(process.stdout, encoding=server.encoding, errors=server.encoding_error_handler)
        try:
            async with read_stream_writer:
                buffer = ""
                async for chunk in stdout:
                    lines = (buffer + chunk).split("\n")
                    buffer = lines.pop()
                    for line in lines:
                        if not line.strip():
                            continue
                        try:
                            msg = types.jsonrpc_message_adapter.validate_json(line, by_name=False)
                            await read_stream_writer.send(SessionMessage(msg))
                        except Exception as exc:
                            await read_stream_writer.send(exc)
        except (anyio.ClosedResourceError, anyio.BrokenResourceError, ConnectionError, OSError):
            pass

    async def _stdin_writer() -> None:
        assert process.stdin is not None
        try:
            async with write_stream_reader:
                async for session_message in write_stream_reader:
                    payload = session_message.message.model_dump_json(by_alias=True, exclude_unset=True)
                    encoded = (payload + "\n").encode(encoding=server.encoding, errors=server.encoding_error_handler)
                    await process.stdin.send(encoded)
        except (anyio.ClosedResourceError, anyio.BrokenResourceError, OSError):
            with contextlib.suppress(Exception):
                await read_stream_writer.aclose()

    async with anyio.create_task_group() as tg:
        tg.start_soon(_stdout_reader)
        tg.start_soon(_stdin_writer)
        try:
            yield read_stream, write_stream
        finally:
            with anyio.CancelScope(shield=True):
                read_stream.close()
                write_stream.close()
                # Close stdin, end the entire tree, and reap the direct child immediately.
                if process.stdin is not None:
                    with contextlib.suppress(Exception):
                        await process.stdin.aclose()
                ended = False
                for patience in (1.0, 0.5):
                    try:
                        ended = await terminate_process_group(process, tree, term_timeout=patience,
                                                             kill_timeout=patience)
                    except Exception:
                        ended = False
                    if ended:
                        break
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(process.wait(), timeout=2.0)
                with contextlib.suppress(Exception):
                    await process.aclose()
                for stream in (read_stream_writer, write_stream_reader):
                    with contextlib.suppress(Exception):
                        await stream.aclose()
            tg.cancel_scope.cancel()
            if not ended:
                tree.release()
                logger.warning("could not confirm that the upstream MCP process tree has exited")
                raise RuntimeError("could not confirm that the upstream MCP process tree has exited")


class UpstreamMCPClient:
    """Managed client connection to a single upstream MCP server (stdio, Streamable-HTTP, or SSE).

    Runs the underlying anyio transport and `ClientSession` inside a single dedicated owner task so
    anyio cancel scopes are always entered and exited from the exact same task.
    """

    def __init__(
        self,
        spec: UpstreamServerSpec,
        *,
        resolved_command: Sequence[str] | None = None,
        stdio_cwd: Path | None = None,
        on_tools_list_changed: Callable[[], Coroutine[Any, Any, None]] | None = None,
    ) -> None:
        self.spec = spec
        self._resolved_command = tuple(resolved_command) if resolved_command is not None else None
        self.stdio_cwd = (
            stdio_cwd
            if stdio_cwd is not None
            else (Path(spec.cwd or ".").resolve() if spec.transport == "stdio" else None)
        )
        self._on_tools_list_changed = on_tools_list_changed
        self._owner_task: asyncio.Task[None] | None = None
        self._ready_event: asyncio.Event | None = None
        self._close_event: asyncio.Event | None = None
        self._startup_error: BaseException | None = None
        self._teardown_error: BaseException | None = None
        self._session: ClientSession | None = None
        self.server_name: str | None = None
        self.server_version: str | None = None
        self._closed = False
        self._io_lock = asyncio.Lock()

    @property
    def connected(self) -> bool:
        owner_running = self._owner_task is not None and not self._owner_task.done()
        return self._session is not None and not self._closed and owner_running

    async def _handle_message(self, msg: Any) -> None:
        root = getattr(msg, "root", msg)
        if isinstance(root, types.ToolListChangedNotification) and self._on_tools_list_changed is not None:
            try:
                await self._on_tools_list_changed()
            except Exception as exc:
                logger.debug("Upstream tools/list_changed callback failed: %s", exc)

    async def _open_transport(self, stack: AsyncExitStack) -> tuple[Any, Any]:
        spec = self.spec
        if spec.transport == "stdio":
            assert spec.command is not None
            cmd = list(self._resolved_command) if self._resolved_command is not None else resolve_upstream_command(spec)
            assert cmd is not None
            params = StdioServerParameters(
                command=cmd[0], args=cmd[1:], env=_build_minimal_stdio_env(spec), cwd=self.stdio_cwd
            )
            return await stack.enter_async_context(_reaping_stdio_client(params, errlog=sys.stderr))
        assert spec.url is not None
        factory = _http_client_factory(spec)
        if spec.transport == "streamable-http":
            client = await stack.enter_async_context(factory(headers=_expand_upstream_headers(spec)))
            streams = await stack.enter_async_context(
                streamable_http_client(spec.url, http_client=client, terminate_on_close=True)
            )
            return streams[0], streams[1]
        if spec.transport == "sse":
            return await stack.enter_async_context(
                sse_client(
                    spec.url,
                    headers=_expand_upstream_headers(spec),
                    timeout=spec.startup_timeout,
                    sse_read_timeout=max(spec.request_timeout, 60.0),
                    httpx_client_factory=factory,
                )
            )
        raise ValueError(f"Unsupported upstream transport: {spec.transport!r}")

    async def _run_lifecycle(self) -> None:
        assert self._ready_event is not None and self._close_event is not None
        try:
            async with AsyncExitStack() as stack:
                read_stream, write_stream = await self._open_transport(stack)
                session = await stack.enter_async_context(
                    ClientSession(read_stream, write_stream, message_handler=self._handle_message)
                )
                init_res = await asyncio.wait_for(session.initialize(), timeout=self.spec.startup_timeout)
                srv_info = getattr(init_res, "serverInfo", None) or getattr(init_res, "server_info", None)
                self.server_name = getattr(srv_info, "name", None) if srv_info is not None else None
                self.server_version = getattr(srv_info, "version", None) if srv_info is not None else None
                self._session = session
                self._ready_event.set()
                await self._close_event.wait()
        except BaseException as exc:
            if not self._ready_event.is_set():
                self._startup_error = exc
                self._ready_event.set()
            elif not isinstance(exc, asyncio.CancelledError):
                self._teardown_error = exc
                logger.warning(
                    "UpstreamMCPClient teardown failed; the cause is not logged: it may name a command, a path or a header"
                )
        finally:
            self._session = None
            self._closed = True
            if not self._ready_event.is_set():
                self._ready_event.set()

    async def connect(self) -> None:
        """Connect to the upstream MCP server and complete handshake with guaranteed cleanup on error."""
        if self.connected:
            return
        self._closed = False
        self._startup_error = None
        self._teardown_error = None
        self._ready_event = asyncio.Event()
        self._close_event = asyncio.Event()
        self._owner_task = asyncio.create_task(self._run_lifecycle())
        try:
            await asyncio.wait_for(self._ready_event.wait(), timeout=self.spec.startup_timeout + 1.0)
        except BaseException as start_exc:
            await self._close_after_failure(start_exc)
        if self._startup_error is not None:
            await self._close_after_failure(_unwrap_single(self._startup_error))
        if self._session is None:
            await self.close()
            raise RuntimeError("Upstream MCP client failed to initialize session.")

    async def _close_after_failure(self, err: BaseException) -> None:
        """Tear down after a failed start and raise `err`, naming a teardown that failed as well.

        A teardown failure is named, never chained: it may name a command, a path or a header."""
        try:
            await self.close()
        except BaseException:
            raise RuntimeError(f"{err}; additionally the upstream session's teardown failed") from None
        raise err

    async def list_tools_all(self, *, max_pages: int = 20) -> tuple[list[types.Tool], bool]:
        """Drain paginated `tools/list` results from upstream; return `(tools, catalog_complete)`."""
        if self._session is None:
            raise RuntimeError("Upstream MCP client is not connected.")
        async with self._io_lock:
            tools: list[types.Tool] = []
            seen_cursors: set[str] = set()
            cursor: str | None = None
            for _ in range(max_pages):
                params = None if cursor is None else types.PaginatedRequestParams(cursor=cursor)
                res = await asyncio.wait_for(
                    self._session.list_tools(params=params), timeout=self.spec.request_timeout
                )
                tools.extend(res.tools)
                next_cur = getattr(res, "nextCursor", None) or getattr(res, "next_cursor", None)
                if not next_cur:
                    return tools, True
                next_str = str(next_cur)
                if next_str in seen_cursors:
                    logger.warning("Upstream tools/list pagination cursor cycle detected: %s", next_str)
                    return tools, False
                seen_cursors.add(next_str)
                cursor = next_str
            logger.warning("Upstream tools/list exceeded max_pages=%d; marking catalog incomplete.", max_pages)
            return tools, False

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        """Forward a single `tools/call` request upstream with bounded timeout."""
        if self._session is None:
            raise RuntimeError("Upstream MCP client is not connected.")
        async with self._io_lock:
            return await asyncio.wait_for(self._session.call_tool(name, arguments), timeout=self.spec.request_timeout)

    async def close(self) -> None:
        """Signal the owner task to tear down the session and propagate any teardown failure."""
        self._closed = True
        if self._close_event is not None:
            self._close_event.set()
        task, self._owner_task = self._owner_task, None
        teardown_error: BaseException | None = None
        if task is not None:
            if not task.done():
                try:
                    await asyncio.wait_for(asyncio.shield(task), timeout=5.0)
                except (TimeoutError, asyncio.CancelledError):
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        teardown_error = RuntimeError("Upstream MCP client teardown timed out before exiting.")
                    except BaseException as exc:
                        teardown_error = exc
                except BaseException as exc:
                    teardown_error = exc
            elif not task.cancelled():
                teardown_error = task.exception()
        if self._teardown_error is not None:
            teardown_error, self._teardown_error = self._teardown_error, None
        self._session = None
        if teardown_error is not None:
            raise _unwrap_single(teardown_error)


def _unwrap_single(exc: BaseException) -> BaseException:
    """Peel an exception group that wraps exactly one exception (anyio task groups raise those)."""
    while isinstance(exc, BaseExceptionGroup) and len(exc.exceptions) == 1:
        exc = exc.exceptions[0]
    return exc
