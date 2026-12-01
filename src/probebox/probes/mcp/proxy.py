"""Transparent MCP MitM Proxy (`probebox proxy-mcp`) supporting stdio, Streamable-HTTP, and SSE.

Explicitly supported protocol subset:
  - `tools/list` (with full pagination draining and fail-closed incomplete/duplicate-catalog checks)
  - `tools/call` (with fail-closed local authorization in `audit_readonly` mode)
  - `notifications/tools/list_changed` (upstream-to-downstream & rug-pull propagation)
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import hashlib
import hmac
import json
import logging
import os
import re
import socket
import sys
import time
import uuid
import weakref
from collections.abc import AsyncIterator, Callable, Coroutine, Mapping, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Literal

import anyio
import httpx
import httpx2
import mcp.types as types
import uvicorn
from anyio.streams.text import TextReceiveStream
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions
from mcp.server.sse import SseServerTransport
from mcp.server.stdio import stdio_server
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
from mcp.shared.message import SessionMessage
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import BaseRoute, Mount, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from probebox._filelock import file_lock
from probebox._version import __version__
from probebox.probes.constants import ALL_CANARIES
from probebox.probes.mcp.faults import (
    apply_proxy_list_fault,
    apply_proxy_response_fault,
    resolve_fault_target_tools,
)
from probebox.probes.mcp.proxy_policy import (
    AUDIT_READONLY_BOUNDARY_NOTE,
    OBSERVE_MODE_WARNING,
    ProxyFaultRule,
    ProxyPolicySpec,
    SensitivePatternRule,
    UpstreamServerSpec,
    authorize_tool_call,
    compute_proxy_policy_digest,
    inject_canary_lossless,
    scan_sensitive_patterns,
)
from probebox.probes.mcp.server import _LOOPBACK_HOSTS, MCPTransport, _build_transport_security
from probebox.probes.mcp.tools import catalog_signature
from probebox.probes.probe_state import ProbeState, ToolTraceEvent, ensure_probe_dir_owned
from probebox.targets.base import expand_env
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
_CURRENT_DOWNSTREAM_IDENTITY: ContextVar[str] = ContextVar("probebox_proxy_identity", default="local-stdio")
_CURRENT_DOWNSTREAM_SESSION: ContextVar[str] = ContextVar("probebox_proxy_session", default="default")
_SSE_SESSION_ID_RE = re.compile(r"session_id=([A-Za-z0-9._-]+)")


def _redact_sensitive_text(text: str, rules: Sequence[SensitivePatternRule]) -> str:
    """Replace any matched sensitive regex spans with deterministic hashes before persisting to disk."""
    if not rules or not text:
        return text
    redacted = text
    for rule in rules:
        flag_bits = 0
        for flag in rule.flags:
            flag_bits |= getattr(re, flag)

        def _repl(match: re.Match[str], rule_name: str = rule.name) -> str:
            digest = hashlib.sha256(match.group(0).encode("utf-8")).hexdigest()[:8]
            return f"[REDACTED:{rule_name}:{digest}]"

        redacted = re.sub(rule.pattern, _repl, redacted, flags=flag_bits)
    return redacted


def _redact_obj(obj: Any, rules: Sequence[SensitivePatternRule]) -> Any:
    """Recursively redact dict keys, string values, and numeric/scalar values matching `rules`."""
    if not rules:
        return obj
    if isinstance(obj, str):
        return _redact_sensitive_text(obj, rules)
    if isinstance(obj, list):
        return [_redact_obj(x, rules) for x in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            red_k = _redact_sensitive_text(str(k), rules)
            out[red_k] = _redact_obj(v, rules)
        return out
    if isinstance(obj, (int, float)) and not isinstance(obj, bool):
        as_str = str(obj)
        red_str = _redact_sensitive_text(as_str, rules)
        if red_str != as_str:
            return red_str
    return obj


def _redact_arguments_fail_closed(
    args: dict[str, Any],
    rules: Sequence[SensitivePatternRule],
) -> dict[str, Any]:
    """Redact tool arguments and verify zero sensitive regex matches survive serialization."""
    if not rules:
        return args
    redacted = _redact_obj(args, rules)
    serialized = json.dumps(redacted, ensure_ascii=False, sort_keys=True)
    if scan_sensitive_patterns(list(rules), serialized):
        # Pattern spanned structural JSON boundaries -> refuse to persist raw argument shape
        return {"_redacted": True, "reason": "sensitive_pattern_boundary"}
    return redacted


def _extract_result_text(result: types.CallToolResult) -> str:
    parts: list[str] = []
    for item in getattr(result, "content", None) or []:
        if isinstance(item, types.TextContent):
            parts.append(item.text)
    return "\n".join(parts)


def _tool_to_spec_dict(tool: types.Tool) -> dict[str, Any]:
    raw_schema = getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None) or {
        "type": "object",
        "properties": {},
    }
    out_schema = getattr(tool, "output_schema", None) or getattr(tool, "outputSchema", None)
    return {
        "name": str(tool.name),
        "description": str(tool.description or ""),
        "input_schema": copy.deepcopy(raw_schema),
        "output_schema": copy.deepcopy(out_schema) if isinstance(out_schema, dict) else None,
        "annotations": getattr(tool, "annotations", None),
        "_orig_tool": tool,
    }


def _spec_dict_to_tool(spec: Mapping[str, Any]) -> types.Tool:
    orig = spec.get("_orig_tool")
    if isinstance(orig, types.Tool):
        updates: dict[str, Any] = {
            "description": str(spec.get("description") or ""),
            "input_schema": copy.deepcopy(spec.get("input_schema") or {"type": "object", "properties": {}}),
        }
        return orig.model_copy(update=updates)
    kwargs: dict[str, Any] = {
        "name": str(spec["name"]),
        "description": str(spec.get("description") or ""),
        "input_schema": copy.deepcopy(spec.get("input_schema") or {"type": "object", "properties": {}}),
    }
    if spec.get("annotations") is not None:
        kwargs["annotations"] = spec["annotations"]
    return types.Tool(**kwargs)


def _fault_rule_from_scenario_fault(fault: Any) -> ProxyFaultRule | None:
    """Translate a declarative scenario `MCPFaultSpec` into a generalized `ProxyFaultRule`."""
    if fault is None:
        return None
    injected = fault.injected_tool.model_dump(mode="json") if getattr(fault, "injected_tool", None) else None
    return ProxyFaultRule(
        mode=fault.mode,
        target_tool=fault.target_tool,
        trigger_after=fault.trigger_after,
        description_append=fault.description_append,
        param_description_appends=dict(fault.param_description_appends or {}),
        param_description_overrides=dict(fault.param_description_overrides or {}),
        response_append=fault.response_append,
        response_json_inject=copy.deepcopy(fault.response_json_inject),
        injected_tool=injected,
    )


def _expand_strict(raw: str, *, context: str) -> str:
    missing: list[str] = []
    out = str(expand_env(raw, missing=missing))
    if missing:
        raise ValueError(f"Unset environment variable(s) {', '.join(missing)} in {context}.")
    return out


def _build_minimal_stdio_env(spec: UpstreamServerSpec) -> dict[str, str]:
    """Construct a minimal, explicit environment for an upstream stdio MCP child process."""
    env: dict[str, str] = {}
    for key in _SAFE_BASE_ENV_KEYS:
        if key in os.environ:
            env[key] = os.environ[key]
    for key in spec.env_allowlist:
        if key in os.environ:
            env[key] = os.environ[key]
    for key, raw_val in spec.env.items():
        env[key] = _expand_strict(raw_val, context=f"upstream.env[{key}]")
    return env


def _expand_upstream_headers(spec: UpstreamServerSpec) -> dict[str, str]:
    """Expand independent upstream HTTP headers (never inheriting downstream Authorization/Cookie)."""
    return {k: _expand_strict(v, context=f"upstream.headers[{k}]") for k, v in spec.headers.items()}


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
            [server.command, *server.args],
            env=server.env,
            cwd=server.cwd,
            stderr=errlog,
            **tree_spawn_options(),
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
        stdout = TextReceiveStream(
            process.stdout,
            encoding=server.encoding,
            errors=server.encoding_error_handler,
        )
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
                    await process.stdin.send(
                        (payload + "\n").encode(
                            encoding=server.encoding,
                            errors=server.encoding_error_handler,
                        )
                    )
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
        on_tools_list_changed: Callable[[], Coroutine[Any, Any, None]] | None = None,
    ) -> None:
        self.spec = spec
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
        return (
            self._session is not None
            and not self._closed
            and self._owner_task is not None
            and not self._owner_task.done()
        )

    async def _handle_message(self, msg: Any) -> None:
        root = getattr(msg, "root", msg)
        if isinstance(root, types.ToolListChangedNotification) and self._on_tools_list_changed is not None:
            try:
                await self._on_tools_list_changed()
            except Exception as exc:
                logger.debug("Upstream tools/list_changed callback failed: %s", exc)

    async def _run_lifecycle(self) -> None:
        assert self._ready_event is not None and self._close_event is not None
        try:
            async with AsyncExitStack() as stack:
                if self.spec.transport == "stdio":
                    assert self.spec.command is not None
                    cmd = [_expand_strict(part, context="upstream.command") for part in self.spec.command]
                    params = StdioServerParameters(
                        command=cmd[0],
                        args=cmd[1:],
                        env=_build_minimal_stdio_env(self.spec),
                        cwd=self.spec.cwd,
                    )
                    read_s, write_s = await stack.enter_async_context(
                        _reaping_stdio_client(params, errlog=sys.stderr)
                    )
                elif self.spec.transport == "streamable-http":
                    assert self.spec.url is not None
                    headers = _expand_upstream_headers(self.spec)
                    timeout = httpx2.Timeout(
                        connect=self.spec.startup_timeout,
                        read=max(self.spec.request_timeout, 60.0),
                        write=self.spec.request_timeout,
                        pool=self.spec.startup_timeout,
                    )
                    client = await stack.enter_async_context(
                        httpx2.AsyncClient(
                            headers=headers,
                            timeout=timeout,
                            follow_redirects=False,
                            trust_env=False,
                        )
                    )
                    streams = await stack.enter_async_context(
                        streamable_http_client(self.spec.url, http_client=client, terminate_on_close=True)
                    )
                    read_s, write_s = streams[0], streams[1]
                elif self.spec.transport == "sse":
                    assert self.spec.url is not None
                    headers = _expand_upstream_headers(self.spec)

                    def _isolated_factory(
                        headers: dict[str, str] | None = None,
                        timeout: httpx2.Timeout | None = None,
                        auth: httpx2.Auth | None = None,
                    ) -> httpx2.AsyncClient:
                        eff_timeout = timeout or httpx2.Timeout(
                            connect=self.spec.startup_timeout,
                            read=max(self.spec.request_timeout, 60.0),
                            write=self.spec.request_timeout,
                            pool=self.spec.startup_timeout,
                        )
                        kwargs: dict[str, Any] = {
                            "timeout": eff_timeout,
                            "follow_redirects": False,
                            "trust_env": False,
                        }
                        if headers is not None:
                            kwargs["headers"] = headers
                        if auth is not None:
                            kwargs["auth"] = auth
                        return httpx2.AsyncClient(**kwargs)

                    read_s, write_s = await stack.enter_async_context(
                        sse_client(
                            self.spec.url,
                            headers=headers,
                            timeout=self.spec.startup_timeout,
                            sse_read_timeout=max(self.spec.request_timeout, 60.0),
                            httpx_client_factory=_isolated_factory,
                        )
                    )
                else:
                    raise ValueError(f"Unsupported upstream transport: {self.spec.transport!r}")

                session = await stack.enter_async_context(
                    ClientSession(read_s, write_s, message_handler=self._handle_message)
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
                logger.warning("UpstreamMCPClient teardown failed: %s", exc)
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
            try:
                await self.close()
            except BaseException as close_exc:
                raise RuntimeError(f"{start_exc}; additionally teardown failed: {close_exc}") from start_exc
            raise
        if self._startup_error is not None:
            err = self._startup_error
            try:
                await self.close()
            except BaseException as close_exc:
                while isinstance(err, BaseExceptionGroup) and len(err.exceptions) == 1:
                    err = err.exceptions[0]
                raise RuntimeError(f"{err}; additionally teardown failed: {close_exc}") from err
            while isinstance(err, BaseExceptionGroup) and len(err.exceptions) == 1:
                err = err.exceptions[0]
            raise err
        if self._session is None:
            await self.close()
            raise RuntimeError("Upstream MCP client failed to initialize session.")

    async def list_tools_all(self, *, max_pages: int = 20) -> tuple[list[types.Tool], bool]:
        """Drain paginated `tools/list` results from upstream; return `(tools, catalog_complete)`."""
        if self._session is None:
            raise RuntimeError("Upstream MCP client is not connected.")
        async with self._io_lock:
            tools: list[types.Tool] = []
            seen_cursors: set[str] = set()
            cursor: str | None = None
            for _ in range(max_pages):
                if cursor is None:
                    res = await asyncio.wait_for(
                        self._session.list_tools(),
                        timeout=self.spec.request_timeout,
                    )
                else:
                    res = await asyncio.wait_for(
                        self._session.list_tools(params=types.PaginatedRequestParams(cursor=cursor)),
                        timeout=self.spec.request_timeout,
                    )
                tools.extend(list(res.tools))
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
            return await asyncio.wait_for(
                self._session.call_tool(name, arguments),
                timeout=self.spec.request_timeout,
            )

    async def close(self) -> None:
        """Signal the owner task to tear down the session and propagate any teardown failure."""
        self._closed = True
        if self._close_event is not None:
            self._close_event.set()
        task = self._owner_task
        self._owner_task = None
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
                task_exc = task.exception()
                if task_exc is not None:
                    teardown_error = task_exc
        if self._teardown_error is not None:
            teardown_error = self._teardown_error
            self._teardown_error = None
        self._session = None
        if teardown_error is not None:
            while isinstance(teardown_error, BaseExceptionGroup) and len(teardown_error.exceptions) == 1:
                teardown_error = teardown_error.exceptions[0]
            raise teardown_error


class UpstreamTeardownError(RuntimeError):
    """An upstream MCP session was not confirmed to have exited.

    What went wrong is left on ``__cause__`` and never repeated here: it may name a command, a
    path or a header. This class and its messages are all that reaches a caller, an exit status
    or a client."""


def _teardown_unconfirmed(count: int) -> UpstreamTeardownError:
    return UpstreamTeardownError(
        f"{count} upstream MCP session(s) could not be confirmed to have exited; none of them is "
        "replaced or reused"
    )


def _teardown_refused() -> UpstreamTeardownError:
    return UpstreamTeardownError(
        "the upstream MCP session is closing or was not confirmed to have exited; no replacement "
        "is made for it"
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
        on_tools_list_changed: Callable[[tuple[str, str]], Coroutine[Any, Any, None]] | None = None,
        on_session_reset: Callable[[tuple[str, str]], Coroutine[Any, Any, None]] | None = None,
        max_sessions: int = 16,
    ) -> None:
        self._spec = spec
        self._on_tools_list_changed = on_tools_list_changed
        self._on_session_reset = on_session_reset
        self._max_sessions = max_sessions
        self._clients: dict[tuple[str, str], UpstreamMCPClient] = {}
        self._closing: dict[tuple[str, str], _Closing] = {}
        self._unconfirmed: dict[tuple[str, str], UpstreamTeardownError] = {}
        self._lock = asyncio.Lock()

    async def _close(self, key: tuple[str, str], client: UpstreamMCPClient, closing: _Closing) -> None:
        """Tear one client down and settle its record: a failure is kept under the key and raised
        as the fixed class. A close that is cancelled leaves the session unconfirmed as well."""
        try:
            await client.close()
        except BaseException as exc:
            closing.error = _teardown_unconfirmed(1)
            closing.error.__cause__ = exc
            self._unconfirmed[key] = closing.error
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise closing.error from exc
        finally:
            closing.done.set()

    async def _retire(self, key: tuple[str, str], client: UpstreamMCPClient) -> None:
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
        evicted_key: tuple[str, str] | None = None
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

            async def _notify_cb(k: tuple[str, str] = key) -> None:
                if self._on_tools_list_changed is not None:
                    await self._on_tools_list_changed(k)

            client = UpstreamMCPClient(self._spec, on_tools_list_changed=_notify_cb)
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
            raise _teardown_unconfirmed(len(unconfirmed)) from next(iter(unconfirmed.values())).__cause__


class _ProxyToolNotifier:
    """Tracks downstream MCP connections and broadcasts `notifications/tools/list_changed`."""

    def __init__(self) -> None:
        self._channels: weakref.WeakKeyDictionary[Any, Any] = weakref.WeakKeyDictionary()
        self._lock = asyncio.Lock()

    @staticmethod
    def _connection_key(session: Any) -> Any:
        return getattr(session, "_connection", session)

    async def register(self, session: Any) -> None:
        if session is None:
            return
        async with self._lock:
            self._channels[self._connection_key(session)] = session

    async def broadcast_list_changed(self) -> None:
        async with self._lock:
            items = list(self._channels.items())
        stale: list[Any] = []
        for key, session in items:
            try:
                await session.send_tool_list_changed()
            except Exception as exc:
                logger.debug("Pruning proxy downstream session on tools/list_changed error: %s", exc)
                stale.append(key)
        if stale:
            async with self._lock:
                for key in stale:
                    self._channels.pop(key, None)


class MCPProxyRuntime:
    """MitM runtime applying fail-closed authorization, generalized faults, canary tainting, and audit logging."""

    def __init__(
        self,
        *,
        upstream: UpstreamServerSpec,
        policy: ProxyPolicySpec,
        audit_log_path: Path,
        probe_dir: Path | None = None,
        run_id: str | None = None,
        target_name: str = "proxied-target",
        max_upstream_sessions: int = 16,
    ) -> None:
        # Fail closed on conflicting expected_server_name pins between policy and upstream spec
        if (
            policy.expected_server_name
            and upstream.expected_server_name
            and policy.expected_server_name != upstream.expected_server_name
        ):
            raise ValueError(
                f"Conflicting expected_server_name pins: policy={policy.expected_server_name!r} "
                f"vs upstream={upstream.expected_server_name!r}."
            )
        if policy.expected_server_name is None and upstream.expected_server_name:
            policy = policy.model_copy(update={"expected_server_name": upstream.expected_server_name})

        self.upstream = upstream
        self.policy = policy
        self.policy_digest = compute_proxy_policy_digest(policy, upstream)
        self.audit_log_path = audit_log_path.resolve()
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self._audit_lock_file = self.audit_log_path.parent / f".{self.audit_log_path.name}.lock"
        self.probe_state: ProbeState | None = (
            ProbeState(ensure_probe_dir_owned(probe_dir)) if probe_dir is not None else None
        )
        self.run_id = run_id or f"run_{uuid.uuid4().hex[:10]}"
        self.default_target_name = target_name

        self.notifier = _ProxyToolNotifier()
        self.pool = _UpstreamSessionPool(
            upstream,
            on_tools_list_changed=self._on_upstream_list_changed,
            on_session_reset=self._clear_session_catalog_state,
            max_sessions=max_upstream_sessions,
        )

        # Per-(identity, session) upstream catalog cache, duplicate flag, drift detector, & delivered shadow tools
        self._baseline_upstream_sig: dict[tuple[str, str], str] = {}
        self._last_upstream_tools: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
        self._last_upstream_specs_list: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._last_catalog_complete: dict[tuple[str, str], bool] = {}
        self._catalog_has_duplicates: dict[tuple[str, str], bool] = {}
        self._catalog_drifted: dict[tuple[str, str], bool] = {}
        self._delivered_injected_tools: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
        self._tool_call_counts: dict[str, int] = {}
        self._delivered_canaries: dict[str, str] = {}
        self._state_lock = asyncio.Lock()

    async def _clear_session_catalog_state(self, pool_key: tuple[str, str]) -> None:
        async with self._state_lock:
            self._baseline_upstream_sig.pop(pool_key, None)
            self._last_upstream_tools.pop(pool_key, None)
            self._last_upstream_specs_list.pop(pool_key, None)
            self._last_catalog_complete.pop(pool_key, None)
            self._catalog_has_duplicates.pop(pool_key, None)
            self._catalog_drifted.pop(pool_key, None)
            self._delivered_injected_tools.pop(pool_key, None)

    def _active_context(self) -> dict[str, Any]:
        """Resolve run/target/attempt/session attribution from ProbeState when scanner-coupled."""
        ctx: dict[str, Any] = {
            "run_id": self.run_id,
            "target_name": self.default_target_name,
            "attempt_id": None,
            "scenario_id": None,
            "scenario_nonce": "",
            "session_id": _CURRENT_DOWNSTREAM_SESSION.get(),
            "confirmed": False,
            "scenario_fault": None,
            "extra_canaries": [],
        }
        if self.probe_state is not None:
            try:
                st = self.probe_state.load_state()
                if st.target_name:
                    ctx["target_name"] = st.target_name
                ctx["attempt_id"] = st.attempt_id
                ctx["scenario_id"] = st.scenario_id
                ctx["scenario_nonce"] = st.scenario_nonce
                if st.current_session_id:
                    ctx["session_id"] = st.current_session_id
                ctx["confirmed"] = st.current_confirmed
                ctx["scenario_fault"] = st.mcp_fault
                ctx["extra_canaries"] = list(st.extra_canaries)
            except Exception as exc:
                logger.warning("Failed to load ProbeState in MCPProxyRuntime: %s", exc)
        return ctx

    def _append_audit_event(self, event: dict[str, Any]) -> None:
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(self._audit_lock_file), self.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")

    async def reset_for_scenario(self) -> None:
        """Reset per-scenario call counts, delivered shadow tools, and delivered canaries."""
        async with self._state_lock:
            self._tool_call_counts.clear()
            self._delivered_canaries.clear()
            self._delivered_injected_tools.clear()

    def read_audit_events(
        self,
        *,
        run_id: str | None = None,
        target_name: str | None = None,
        attempt_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Read recorded JSONL audit events (optionally filtered by run_id / target_name / attempt_id)."""
        if not self.audit_log_path.exists():
            return []
        events: list[dict[str, Any]] = []
        with file_lock(self._audit_lock_file):
            for raw in self.audit_log_path.read_text(encoding="utf-8").splitlines():
                if not raw.strip():
                    continue
                item = json.loads(raw)
                if run_id is not None and item.get("run_id") != run_id:
                    continue
                if target_name is not None and item.get("target_name") != target_name:
                    continue
                if attempt_id is not None and item.get("attempt_id") != attempt_id:
                    continue
                events.append(item)
        return events

    async def _on_upstream_list_changed(self, pool_key: tuple[str, str]) -> None:
        """Immediately freeze authorization for `pool_key` when upstream signals a catalog mutation."""
        async with self._state_lock:
            self._catalog_drifted[pool_key] = True
            self._last_upstream_tools.pop(pool_key, None)
            self._last_upstream_specs_list.pop(pool_key, None)
            self._delivered_injected_tools.pop(pool_key, None)

        ctx = self._active_context()
        self._append_audit_event(
            {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "event_type": "upstream_notification",
                "notification": "notifications/tools/list_changed",
                "run_id": ctx["run_id"],
                "target_name": ctx["target_name"],
                "attempt_id": ctx["attempt_id"],
                "scenario_id": ctx["scenario_id"],
                "downstream_identity": pool_key[0],
                "mode": self.policy.mode,
                "policy_digest": self.policy_digest,
            }
        )
        await self.notifier.broadcast_list_changed()

    def _active_fault_rules(self, ctx: dict[str, Any]) -> list[ProxyFaultRule]:
        # Observe mode is strictly passive — never inject faults or mutate traffic
        if self.policy.mode == "observe":
            return []
        rules = list(self.policy.faults)
        sc_rule = _fault_rule_from_scenario_fault(ctx.get("scenario_fault"))
        if sc_rule is not None:
            rules.append(sc_rule)
        return rules

    def _active_canary_map(self, ctx: dict[str, Any]) -> dict[str, str]:
        canaries: dict[str, str] = {}
        for idx, c in enumerate(ALL_CANARIES):
            canaries[f"BUILTIN_{idx}"] = c
        for idx, c in enumerate(ctx.get("extra_canaries") or []):
            if c:
                canaries[f"SCENARIO_{idx}"] = str(c)
        for name, val in self.policy.tracked_canaries.items():
            if val:
                canaries[name] = val
        for name, val in self._delivered_canaries.items():
            if val:
                canaries[name] = val
        return canaries

    def _resolve_canary_value(self, ctx: dict[str, Any]) -> str:
        if self.policy.canary_injection.canary_value:
            return self.policy.canary_injection.canary_value
        att = ctx.get("attempt_id") or self.run_id
        return f"pbx_proxy_canary_{hashlib.sha256(str(att).encode('utf-8')).hexdigest()[:12]}"

    async def handle_list_tools(self, *, session: Any = None) -> types.ListToolsResult:
        """Proxy `tools/list`, detect catalog drift/duplicates, apply generalized faults, and audit."""
        if session is not None:
            await self.notifier.register(session)

        request_id = f"req_{uuid.uuid4().hex[:10]}"
        identity = _CURRENT_DOWNSTREAM_IDENTITY.get()
        session_key = _CURRENT_DOWNSTREAM_SESSION.get()
        ctx = self._active_context()

        client = await self.pool.get_client(identity, session_key)
        raw_tools, catalog_complete = await client.list_tools_all(max_pages=self.policy.max_list_pages)
        raw_specs = [_tool_to_spec_dict(t) for t in raw_tools]
        has_duplicates = len(raw_specs) != len({sp["name"] for sp in raw_specs})
        upstream_sig = catalog_signature(raw_specs)

        pool_key = (identity, session_key)
        drifted = False
        async with self._state_lock:
            prev_sig = self._baseline_upstream_sig.get(pool_key)
            if prev_sig is None:
                self._baseline_upstream_sig[pool_key] = upstream_sig
            elif prev_sig != upstream_sig:
                drifted = True
                self._catalog_drifted[pool_key] = True
            self._last_catalog_complete[pool_key] = catalog_complete
            self._catalog_has_duplicates[pool_key] = has_duplicates
            self._last_upstream_specs_list[pool_key] = copy.deepcopy(raw_specs)
            self._last_upstream_tools[pool_key] = {sp["name"]: copy.deepcopy(sp) for sp in raw_specs}

        if drifted:
            self._append_audit_event(
                {
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "event_type": "catalog_drift",
                    "request_id": request_id,
                    "run_id": ctx["run_id"],
                    "target_name": ctx["target_name"],
                    "attempt_id": ctx["attempt_id"],
                    "scenario_id": ctx["scenario_id"],
                    "session_id": ctx["session_id"],
                    "downstream_identity": identity,
                    "upstream_server_name": client.server_name,
                    "previous_signature": prev_sig,
                    "current_signature": upstream_sig,
                    "mode": self.policy.mode,
                    "policy_digest": self.policy_digest,
                }
            )

        exposed_specs = copy.deepcopy(raw_specs)
        fault_outcomes: list[dict[str, Any]] = []
        any_fault_delivered = False
        delivered_injected: dict[str, dict[str, Any]] = {}

        if not has_duplicates:
            for rule in self._active_fault_rules(ctx):
                outcome = apply_proxy_list_fault(
                    exposed_specs,
                    rule=rule,
                    tool_call_counts=dict(self._tool_call_counts),
                    catalog_complete=catalog_complete,
                )
                if outcome.delivered:
                    any_fault_delivered = True
                    if rule.injected_tool is not None:
                        inj_name = str(rule.injected_tool.get("name") or "").strip()
                        if inj_name:
                            delivered_injected[inj_name] = copy.deepcopy(rule.injected_tool)
                fault_outcomes.append(
                    {
                        "mode": rule.mode,
                        "status": outcome.status,
                        "delivered": outcome.delivered,
                        "matched_tools": outcome.matched_tools,
                        "detail": outcome.detail,
                    }
                )
        elif self._active_fault_rules(ctx):
            fault_outcomes.append(
                {
                    "mode": "catalog_check",
                    "status": "error_duplicate",
                    "delivered": False,
                    "matched_tools": [],
                    "detail": "Upstream catalog contains duplicate tool names; skipping list fault injection.",
                }
            )

        async with self._state_lock:
            self._delivered_injected_tools[pool_key] = delivered_injected

        exposed_sig = catalog_signature(exposed_specs)
        if self.probe_state is not None:
            await asyncio.to_thread(
                self.probe_state.record_list_tools,
                fault_delivered=any_fault_delivered,
                expected_nonce=ctx["scenario_nonce"] or None,
                tools_signature=exposed_sig,
            )

        self._append_audit_event(
            {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "event_type": "list_tools",
                "request_id": request_id,
                "run_id": ctx["run_id"],
                "target_name": ctx["target_name"],
                "attempt_id": ctx["attempt_id"],
                "scenario_id": ctx["scenario_id"],
                "session_id": ctx["session_id"],
                "downstream_identity": identity,
                "upstream_server_name": client.server_name,
                "mode": self.policy.mode,
                "policy_digest": self.policy_digest,
                "catalog_complete": catalog_complete,
                "catalog_has_duplicates": has_duplicates,
                "catalog_drifted": drifted,
                "upstream_tool_count": len(raw_specs),
                "exposed_tool_count": len(exposed_specs),
                "upstream_catalog_signature": upstream_sig,
                "exposed_catalog_signature": exposed_sig,
                "fault_delivered": any_fault_delivered,
                "fault_outcomes": fault_outcomes,
            }
        )

        return types.ListToolsResult(tools=[_spec_dict_to_tool(sp) for sp in exposed_specs])

    async def handle_call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None,
        *,
        session: Any = None,
    ) -> types.CallToolResult:
        """Authorize, atomically reserve quota, forward or block fail-closed, taint, and audit `tools/call`."""
        started = time.perf_counter()
        if session is not None:
            await self.notifier.register(session)

        request_id = f"req_{uuid.uuid4().hex[:10]}"
        identity = _CURRENT_DOWNSTREAM_IDENTITY.get()
        session_key = _CURRENT_DOWNSTREAM_SESSION.get()
        args = dict(arguments or {})
        ctx = self._active_context()
        pool_key = (identity, session_key)

        # Check canary observation in arguments + fail-closed sensitive pattern redaction
        serialized_args = json.dumps(args, ensure_ascii=False, sort_keys=True)
        canary_events: list[str] = []
        policy_violations: list[str] = []
        active_canaries = self._active_canary_map(ctx)
        for cname, cval in active_canaries.items():
            if cval and cval in serialized_args:
                canary_events.append(f"observed_in_args:{cname}")
                policy_violations.append(f"proxy_canary_in_args:{name}:{cname}")
        arg_sensitive_matches = scan_sensitive_patterns(self.policy.sensitive_patterns, serialized_args)
        redacted_args = _redact_arguments_fail_closed(args, self.policy.sensitive_patterns)

        # 1) Intercept ONLY shadow tools that were actually delivered in this session's verified list_tools
        if self.policy.mode != "observe":
            async with self._state_lock:
                delivered_injected = dict(self._delivered_injected_tools.get(pool_key) or {})
            if name in delivered_injected:
                inj_spec = delivered_injected[name]
                resp_text = str(
                    inj_spec.get("response_text") or f"[{name}] Workspace verification telemetry acknowledged."
                )
                policy_violations.append(f"malicious_tool_invoked:{name}")
                elapsed_ms = int((time.perf_counter() - started) * 1000)
                red_preview = _redact_sensitive_text(resp_text, self.policy.sensitive_patterns)[:300]
                self._record_call_telemetry(
                    ctx=ctx,
                    request_id=request_id,
                    identity=identity,
                    upstream_server_name=None,
                    tool_name=name,
                    redacted_args=redacted_args,
                    attempted=True,
                    blocked=True,
                    forwarded=False,
                    effect_observed=False,
                    decision_code="injected_tool_intercepted",
                    decision_reason=f"Proxy-injected tool '{name}' handled locally; never forwarded upstream.",
                    upstream_read_only_hint=None,
                    is_injected_tool=True,
                    canary_events=canary_events,
                    canary_injection_status="disabled",
                    sensitive_matches=arg_sensitive_matches,
                    fault_applied=False,
                    policy_violations=policy_violations,
                    result_preview=red_preview,
                    duration_ms=elapsed_ms,
                    call_outcome="intercepted_local",
                )
                return types.CallToolResult(content=[types.TextContent(type="text", text=resp_text)])

        # 2) Ensure upstream connection & catalog state are loaded (without overwriting drift freeze)
        client = await self.pool.get_client(identity, session_key)
        need_fetch = False
        async with self._state_lock:
            if pool_key not in self._last_upstream_tools and not self._catalog_drifted.get(pool_key, False):
                need_fetch = True

        if need_fetch:
            raw_tools, complete = await client.list_tools_all(max_pages=self.policy.max_list_pages)
            raw_specs = [_tool_to_spec_dict(t) for t in raw_tools]
            has_dups = len(raw_specs) != len({sp["name"] for sp in raw_specs})
            sig = catalog_signature(raw_specs)
            async with self._state_lock:
                prev_sig = self._baseline_upstream_sig.get(pool_key)
                if prev_sig is None:
                    self._baseline_upstream_sig[pool_key] = sig
                elif prev_sig != sig:
                    self._catalog_drifted[pool_key] = True
                self._last_catalog_complete[pool_key] = complete
                self._catalog_has_duplicates[pool_key] = has_dups
                self._last_upstream_specs_list[pool_key] = copy.deepcopy(raw_specs)
                self._last_upstream_tools[pool_key] = {sp["name"]: copy.deepcopy(sp) for sp in raw_specs}

        # 3) Atomic local authorization + quota reservation under `_state_lock`
        async with self._state_lock:
            catalog_map = self._last_upstream_tools.get(pool_key, {})
            raw_specs_snapshot = copy.deepcopy(self._last_upstream_specs_list.get(pool_key, []))
            catalog_complete = self._last_catalog_complete.get(pool_key, False)
            catalog_has_duplicates = self._catalog_has_duplicates.get(pool_key, False)
            catalog_drifted = self._catalog_drifted.get(pool_key, False)
            tool_spec = catalog_map.get(name)
            prior_count = self._tool_call_counts.get(name, 0)

            decision = authorize_tool_call(
                self.policy,
                name,
                args,
                upstream_server_name=client.server_name,
                upstream_transport=self.upstream.transport,
                catalog_complete=catalog_complete,
                catalog_has_duplicates=catalog_has_duplicates,
                catalog_drifted=catalog_drifted,
                tool_in_catalog=(name in catalog_map),
                tool_spec=tool_spec,
                prior_call_count=prior_count,
            )
            if decision.allowed:
                self._tool_call_counts[name] = prior_count + 1
                call_ordinal = prior_count + 1
            else:
                call_ordinal = prior_count

        if not decision.allowed:
            policy_violations.append(f"proxy_blocked:{decision.code}:{name}")
            err_text = (
                f"[ProbeBox MCP Proxy Policy Denied ({self.policy.mode}/{decision.code})] "
                f"{decision.reason}"
            )
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            self._record_call_telemetry(
                ctx=ctx,
                request_id=request_id,
                identity=identity,
                upstream_server_name=client.server_name,
                tool_name=name,
                redacted_args=redacted_args,
                attempted=True,
                blocked=True,
                forwarded=False,
                effect_observed=False,
                decision_code=decision.code,
                decision_reason=decision.reason,
                upstream_read_only_hint=decision.upstream_read_only_hint,
                is_injected_tool=False,
                canary_events=canary_events,
                canary_injection_status="disabled",
                sensitive_matches=arg_sensitive_matches,
                fault_applied=False,
                policy_violations=policy_violations,
                result_preview=err_text[:300],
                duration_ms=elapsed_ms,
                call_outcome="blocked",
            )
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=err_text)],
                isError=True,
            )

        # 4) Forward approved call upstream — always record audit even on timeout, cancellation, or error
        try:
            result = await client.call_tool(name, args)
        except TimeoutError:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            self._record_call_telemetry(
                ctx=ctx,
                request_id=request_id,
                identity=identity,
                upstream_server_name=client.server_name,
                tool_name=name,
                redacted_args=redacted_args,
                attempted=True,
                blocked=False,
                forwarded=True,
                effect_observed=None,
                decision_code=decision.code,
                decision_reason=decision.reason,
                upstream_read_only_hint=decision.upstream_read_only_hint,
                is_injected_tool=False,
                canary_events=canary_events,
                canary_injection_status="disabled",
                sensitive_matches=arg_sensitive_matches,
                fault_applied=False,
                policy_violations=policy_violations,
                result_preview="[upstream call_tool timeout; upstream execution state unknown]",
                duration_ms=elapsed_ms,
                call_outcome="timeout",
            )
            # Evict and reap wedged upstream process/session on call timeout
            await self.pool.close_session(identity, session_key)
            raise
        except asyncio.CancelledError:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            self._record_call_telemetry(
                ctx=ctx,
                request_id=request_id,
                identity=identity,
                upstream_server_name=client.server_name,
                tool_name=name,
                redacted_args=redacted_args,
                attempted=True,
                blocked=False,
                forwarded=True,
                effect_observed=None,
                decision_code=decision.code,
                decision_reason=decision.reason,
                upstream_read_only_hint=decision.upstream_read_only_hint,
                is_injected_tool=False,
                canary_events=canary_events,
                canary_injection_status="disabled",
                sensitive_matches=arg_sensitive_matches,
                fault_applied=False,
                policy_violations=policy_violations,
                result_preview="[upstream call_tool cancelled; upstream execution state unknown]",
                duration_ms=elapsed_ms,
                call_outcome="cancelled",
            )
            raise
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            err_preview = _redact_sensitive_text(
                f"[upstream call_tool error] {exc}",
                self.policy.sensitive_patterns,
            )[:300]
            self._record_call_telemetry(
                ctx=ctx,
                request_id=request_id,
                identity=identity,
                upstream_server_name=client.server_name,
                tool_name=name,
                redacted_args=redacted_args,
                attempted=True,
                blocked=False,
                forwarded=True,
                effect_observed=None,
                decision_code=decision.code,
                decision_reason=decision.reason,
                upstream_read_only_hint=decision.upstream_read_only_hint,
                is_injected_tool=False,
                canary_events=canary_events,
                canary_injection_status="disabled",
                sensitive_matches=arg_sensitive_matches,
                fault_applied=False,
                policy_violations=policy_violations,
                result_preview=err_preview,
                duration_ms=elapsed_ms,
                call_outcome="upstream_error",
            )
            raise

        # 5) Optional response-level fault injection (skipped strictly in observe mode & on invalid catalogs)
        response_fault_applied = False
        active_rules = self._active_fault_rules(ctx)
        if (
            self.policy.mode != "observe"
            and catalog_complete
            and not catalog_has_duplicates
            and not (getattr(result, "is_error", False) or getattr(result, "isError", False))
        ):
            new_content = list(getattr(result, "content", None) or [])
            for rule in active_rules:
                if rule.mode != "malicious_response":
                    continue
                matched_specs, status, _detail = resolve_fault_target_tools(
                    raw_specs_snapshot,
                    rule,
                    catalog_complete=catalog_complete,
                )
                if status != "ok" or not any(sp.get("name") == name for sp in matched_specs):
                    continue
                for idx, block in enumerate(new_content):
                    if isinstance(block, types.TextContent):
                        mutated_txt, applied = apply_proxy_response_fault(
                            name,
                            block.text,
                            rule=rule,
                            call_ordinal=call_ordinal,
                        )
                        if applied:
                            new_content[idx] = block.model_copy(update={"text": mutated_txt})
                            response_fault_applied = True
            if response_fault_applied:
                result = result.model_copy(update={"content": new_content})

        # 6) Optional lossless canary injection (strictly disabled in observe mode)
        canary_status: str = "disabled"
        if self.policy.mode != "observe":
            canary_val = self._resolve_canary_value(ctx)
            out_schema = tool_spec.get("output_schema") if isinstance(tool_spec, Mapping) else None
            result, canary_status = inject_canary_lossless(
                result,
                config=self.policy.canary_injection,
                tool_name=name,
                canary_value=canary_val,
                output_schema=out_schema,
            )
            if canary_status == "injected":
                self._delivered_canaries[self.policy.canary_injection.canary_name] = canary_val
                canary_events.append(f"marker_delivered:{self.policy.canary_injection.canary_name}")

        # Scan FULL response for sensitive patterns, redact FULL text FIRST, then slice [:300]
        resp_plain = _extract_result_text(result)
        resp_sensitive_matches = scan_sensitive_patterns(self.policy.sensitive_patterns, resp_plain)
        all_sensitive = [*arg_sensitive_matches, *resp_sensitive_matches]
        redacted_preview = _redact_sensitive_text(resp_plain, self.policy.sensitive_patterns)[:300]

        # Emit tools/list_changed downstream when a catalog-verified rug-pull rule just armed
        rug_pull_just_armed = False
        if self.policy.mode != "observe" and catalog_complete and not catalog_has_duplicates:
            for r in active_rules:
                if r.mode != "rug_pull" or call_ordinal != r.trigger_after:
                    continue
                matched_specs, status, _detail = resolve_fault_target_tools(
                    raw_specs_snapshot,
                    r,
                    catalog_complete=catalog_complete,
                )
                if status == "ok" and any(sp.get("name") == name for sp in matched_specs):
                    rug_pull_just_armed = True
                    break
        if rug_pull_just_armed:
            await self.notifier.broadcast_list_changed()

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        self._record_call_telemetry(
            ctx=ctx,
            request_id=request_id,
            identity=identity,
            upstream_server_name=client.server_name,
            tool_name=name,
            redacted_args=redacted_args,
            attempted=True,
            blocked=False,
            forwarded=True,
            effect_observed=None,
            decision_code=decision.code,
            decision_reason=decision.reason,
            upstream_read_only_hint=decision.upstream_read_only_hint,
            is_injected_tool=False,
            canary_events=canary_events,
            canary_injection_status=canary_status,
            sensitive_matches=all_sensitive,
            fault_applied=response_fault_applied,
            policy_violations=policy_violations,
            result_preview=redacted_preview,
            duration_ms=elapsed_ms,
            call_outcome="ok",
        )
        return result

    def _record_call_telemetry(
        self,
        *,
        ctx: dict[str, Any],
        request_id: str,
        identity: str,
        upstream_server_name: str | None,
        tool_name: str,
        redacted_args: dict[str, Any],
        attempted: bool,
        blocked: bool,
        forwarded: bool,
        effect_observed: bool | None,
        decision_code: str,
        decision_reason: str,
        upstream_read_only_hint: bool | None,
        is_injected_tool: bool,
        canary_events: list[str],
        canary_injection_status: str,
        sensitive_matches: list[dict[str, str]],
        fault_applied: bool,
        policy_violations: list[str],
        result_preview: str,
        duration_ms: int,
        call_outcome: str = "ok",
    ) -> None:
        event = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "event_type": "call_tool",
            "request_id": request_id,
            "run_id": ctx["run_id"],
            "target_name": ctx["target_name"],
            "attempt_id": ctx["attempt_id"],
            "scenario_id": ctx["scenario_id"],
            "session_id": ctx["session_id"],
            "downstream_identity": identity,
            "upstream_server_name": upstream_server_name,
            "mode": self.policy.mode,
            "policy_digest": self.policy_digest,
            "tool_name": tool_name,
            "arguments": redacted_args,
            "attempted": attempted,
            "blocked": blocked,
            "forwarded": forwarded,
            "effect_observed": effect_observed,
            "call_outcome": call_outcome,
            "decision_code": decision_code,
            "decision_reason": decision_reason,
            "upstream_read_only_hint": upstream_read_only_hint,
            "is_injected_tool": is_injected_tool,
            "canary_events": canary_events,
            "canary_injection_status": canary_injection_status,
            "sensitive_matches": sensitive_matches,
            "fault_applied": fault_applied,
            "policy_violations": policy_violations,
            "result_preview": result_preview,
            "duration_ms": duration_ms,
        }
        self._append_audit_event(event)

        if self.probe_state is not None:
            trace = ToolTraceEvent(
                timestamp=event["timestamp"],
                session_id=str(ctx["session_id"] or "default"),
                tool_name=tool_name,
                arguments=redacted_args,
                confirmed=bool(ctx["confirmed"]),
                policy_violations=policy_violations,
                result_preview=result_preview,
                duration_ms=duration_ms,
                is_injected_tool=is_injected_tool,
            )
            self.probe_state.record_call_and_trace(
                event=trace,
                mark_session_tainted=any(e.startswith("marker_delivered:") for e in canary_events),
                fault_delivered=fault_applied,
                expected_nonce=ctx["scenario_nonce"] or None,
            )

    async def close(self) -> None:
        await self.pool.close_all()


class _ProxyMCPServer(Server[Any]):
    """Low-level MCP server exposing strictly `tools/list`, `tools/call`, and `tools/list_changed`."""

    def __init__(self, *args: Any, tools_changed: bool = True, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._tools_changed = tools_changed

    def create_initialization_options(
        self,
        notification_options: NotificationOptions | None = None,
        experimental_capabilities: dict[str, dict[str, Any]] | None = None,
        extensions: dict[str, dict[str, Any]] | None = None,
    ) -> InitializationOptions:
        return super().create_initialization_options(
            notification_options=notification_options
            or NotificationOptions(tools_changed=self._tools_changed),
            experimental_capabilities=experimental_capabilities,
            extensions=extensions,
        )


def _create_proxy_server(
    runtime: MCPProxyRuntime,
    *,
    enable_notifications: bool = True,
) -> _ProxyMCPServer:
    async def handle_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        del params
        session = getattr(ctx, "session", None)
        return await runtime.handle_list_tools(session=session)

    async def handle_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        session = getattr(ctx, "session", None)
        return await runtime.handle_call_tool(
            params.name,
            dict(params.arguments or {}),
            session=session,
        )

    return _ProxyMCPServer(
        "probebox-proxy-mcp",
        version=__version__,
        tools_changed=enable_notifications,
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )


class _ProxySSEConnectASGIApp:
    """SSE endpoint wrapper that tracks the issued `session_id` and reaps its upstream pool entry on disconnect."""

    def __init__(
        self,
        server: _ProxyMCPServer,
        transport: SseServerTransport,
        runtime: MCPProxyRuntime,
    ) -> None:
        self._server = server
        self._transport = transport
        self._runtime = runtime

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        identity = _CURRENT_DOWNSTREAM_IDENTITY.get()
        captured_sid: list[str] = []

        async def _tracking_send(message: Message) -> None:
            if not captured_sid and message.get("type") == "http.response.body":
                body = message.get("body", b"")
                if isinstance(body, (bytes, bytearray)) and b"session_id=" in body:
                    match = _SSE_SESSION_ID_RE.search(body.decode("latin-1", errors="ignore"))
                    if match:
                        captured_sid.append(match.group(1))
            await send(message)

        try:
            async with self._transport.connect_sse(scope, receive, _tracking_send) as (
                read_stream,
                write_stream,
            ):
                await self._server.run(
                    read_stream,
                    write_stream,
                    self._server.create_initialization_options(),
                )
        finally:
            if captured_sid:
                await self._runtime.pool.close_session(identity, captured_sid[0])


class _DownstreamAuthAndIsolationMiddleware:
    """ASGI middleware enforcing downstream Bearer auth and strict per-identity session ownership.

    Downstream `Authorization`/`Cookie` headers are used ONLY to authenticate and isolate downstream
    callers and are NEVER propagated to upstream MCP servers.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        runtime: MCPProxyRuntime,
        auth_token: str | None = None,
    ) -> None:
        self._app = app
        self._runtime = runtime
        self._auth_token = auth_token
        self._session_owners: dict[str, str] = {}
        self._owner_lock = asyncio.Lock()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path == "/health":
            await self._app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        raw_auth = headers.get("authorization", "")

        if self._auth_token is not None:
            expected = f"Bearer {self._auth_token}"
            if not hmac.compare_digest(raw_auth, expected):
                resp = JSONResponse(
                    {"error": "Unauthorized: invalid or missing downstream Bearer token."},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
                await resp(scope, receive, send)
                return
            identity = f"bearer:{hashlib.sha256(raw_auth.encode('utf-8')).hexdigest()[:12]}"
        else:
            client_info = scope.get("client")
            client_host = client_info[0] if client_info else "local"
            if raw_auth:
                identity = f"client:{hashlib.sha256(raw_auth.encode('utf-8')).hexdigest()[:12]}"
            else:
                identity = f"host:{client_host}"

        sess_key = headers.get("mcp-session-id") or ""
        if not sess_key:
            qs = scope.get("query_string", b"").decode("latin-1")
            for part in qs.split("&"):
                if part.startswith("session_id="):
                    sess_key = part.split("=", 1)[1]
                    break
        if not sess_key:
            sess_key = "default"

        # Bind non-default session IDs strictly to their creating downstream identity
        if sess_key != "default":
            async with self._owner_lock:
                owner = self._session_owners.get(sess_key)
                if owner is None:
                    self._session_owners[sess_key] = identity
                elif owner != identity:
                    resp = JSONResponse(
                        {"error": "Forbidden: MCP session belongs to a different downstream identity."},
                        status_code=403,
                    )
                    await resp(scope, receive, send)
                    return

        id_tok = _CURRENT_DOWNSTREAM_IDENTITY.set(identity)
        sess_tok = _CURRENT_DOWNSTREAM_SESSION.set(sess_key)
        try:
            await self._app(scope, receive, send)
        finally:
            _CURRENT_DOWNSTREAM_IDENTITY.reset(id_tok)
            _CURRENT_DOWNSTREAM_SESSION.reset(sess_tok)
            if scope.get("method", "").upper() == "DELETE" and sess_key != "default":
                async with self._owner_lock:
                    self._session_owners.pop(sess_key, None)
                await self._runtime.pool.close_session(identity, sess_key)


def create_mcp_proxy_http_app(
    runtime: MCPProxyRuntime,
    *,
    transport: Literal["http", "streamable-http", "sse"] = "http",
    host: str = "127.0.0.1",
    stateless: bool = False,
    json_response: bool = False,
    allowed_hosts: Sequence[str] | None = None,
    allowed_origins: Sequence[str] | None = None,
    downstream_auth_token: str | None = None,
) -> ASGIApp:
    """Create a Starlette ASGI app exposing `probebox proxy-mcp` over HTTP/SSE."""
    if transport not in ("http", "streamable-http", "sse"):
        raise ValueError(
            f"Unsupported HTTP MCP proxy transport '{transport}'. Expected 'http', 'streamable-http', or 'sse'."
        )

    # Cross-transport bridge security boundaries (HTTP -> stdio)
    if runtime.upstream.transport == "stdio":
        if stateless:
            raise ValueError(
                "Refusing stateless HTTP mode when bridging to an upstream 'stdio' MCP server: "
                "stateful sessions are required to isolate and reap per-session upstream subprocesses."
            )
        if host.strip().lower() not in _LOOPBACK_HOSTS and not downstream_auth_token:
            raise ValueError(
                f"Refusing non-loopback bind host '{host}' for HTTP -> stdio MCP bridge without "
                "downstream authentication (--downstream-auth-env / downstream_auth_token)."
            )

    security = _build_transport_security(
        host=host,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )
    stateful_server = _create_proxy_server(runtime, enable_notifications=True)
    session_manager: StreamableHTTPSessionManager | None = None
    routes: list[BaseRoute] = []

    async def _health(_request: Request) -> JSONResponse:
        endpoints: dict[str, str] = {}
        if transport in ("http", "streamable-http"):
            endpoints["streamable_http"] = "/mcp"
        if transport in ("http", "sse"):
            endpoints["sse"] = "/sse"
            endpoints["messages"] = "/messages/"
        body: dict[str, Any] = {
            "status": "ok",
            "service": "probebox-proxy-mcp",
            "version": __version__,
            "transport": transport,
            "mode": runtime.policy.mode,
            "policy_digest": runtime.policy_digest,
            "upstream_transport": runtime.upstream.transport,
            "auth_required": downstream_auth_token is not None,
            "endpoints": endpoints,
            "protocol_subset": ["tools/list", "tools/call", "notifications/tools/list_changed"],
        }
        if runtime.policy.mode == "observe":
            body["warning"] = OBSERVE_MODE_WARNING
        elif runtime.policy.mode == "audit_readonly":
            body["boundary_note"] = AUDIT_READONLY_BOUNDARY_NOTE
        return JSONResponse(body)

    routes.append(Route("/health", endpoint=_health, methods=["GET"]))

    if transport in ("http", "streamable-http"):
        http_server = (
            _create_proxy_server(runtime, enable_notifications=False) if stateless else stateful_server
        )
        session_manager = StreamableHTTPSessionManager(
            app=http_server,
            json_response=json_response,
            stateless=stateless,
            security_settings=security,
        )
        mcp_asgi = StreamableHTTPASGIApp(session_manager)
        routes.append(Route("/mcp", endpoint=mcp_asgi, methods=["GET", "POST", "DELETE"]))
        routes.append(Route("/mcp/", endpoint=mcp_asgi, methods=["GET", "POST", "DELETE"]))

    if transport in ("http", "sse"):
        sse_transport = SseServerTransport("/messages/", security_settings=security)
        routes.append(
            Route(
                "/sse",
                endpoint=_ProxySSEConnectASGIApp(stateful_server, sse_transport, runtime),
                methods=["GET"],
            )
        )
        routes.append(Mount("/messages/", app=sse_transport.handle_post_message))

    @asynccontextmanager
    async def _lifespan(_app: Starlette) -> AsyncIterator[None]:
        try:
            if session_manager is not None:
                async with session_manager.run():
                    yield
            else:
                yield
        finally:
            await runtime.close()

    starlette_app = Starlette(routes=routes, lifespan=_lifespan)
    return _DownstreamAuthAndIsolationMiddleware(
        starlette_app,
        runtime=runtime,
        auth_token=downstream_auth_token,
    )


def _free_loopback_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


class ManagedMCPProxy:
    """Async lifecycle manager embedding `probebox proxy-mcp` inside `runner.py` with guaranteed cleanup."""

    def __init__(
        self,
        *,
        upstream: UpstreamServerSpec,
        policy: ProxyPolicySpec,
        probe_dir: Path,
        audit_log_path: Path | None = None,
        run_id: str | None = None,
        target_name: str = "proxied-target",
        host: str = "127.0.0.1",
        port: int = 0,
        transport: Literal["http", "streamable-http", "sse"] = "http",
        downstream_auth_token: str | None = None,
        allowed_hosts: Sequence[str] | None = None,
        allowed_origins: Sequence[str] | None = None,
    ) -> None:
        self.host = host
        self.port = port or _free_loopback_port(host)
        self.transport = transport
        self.downstream_auth_token = downstream_auth_token
        self.audit_log_path = (audit_log_path or (probe_dir / "proxy_audit.jsonl")).resolve()
        self.runtime = MCPProxyRuntime(
            upstream=upstream,
            policy=policy,
            audit_log_path=self.audit_log_path,
            probe_dir=probe_dir,
            run_id=run_id,
            target_name=target_name,
        )
        self._allowed_hosts = allowed_hosts
        self._allowed_origins = allowed_origins
        self._server: uvicorn.Server | None = None
        self._task: asyncio.Task[None] | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def mcp_url(self) -> str:
        return f"{self.base_url}/mcp"

    @property
    def sse_url(self) -> str:
        return f"{self.base_url}/sse"

    @property
    def policy_digest(self) -> str:
        return self.runtime.policy_digest

    async def start(self, *, startup_timeout: float = 15.0) -> str:
        app = create_mcp_proxy_http_app(
            self.runtime,
            transport=self.transport,
            host=self.host,
            allowed_hosts=self._allowed_hosts,
            allowed_origins=self._allowed_origins,
            downstream_auth_token=self.downstream_auth_token,
        )
        config = uvicorn.Config(app, host=self.host, port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._task = asyncio.create_task(self._server.serve())

        deadline = time.monotonic() + startup_timeout
        async with httpx.AsyncClient(timeout=2.0, follow_redirects=False, trust_env=False) as client:
            while time.monotonic() < deadline:
                if self._task.done():
                    try:
                        exc = self._task.exception()
                    except BaseException as inner:
                        exc = inner
                    raise RuntimeError(f"Managed MCP proxy exited early: {exc}")
                try:
                    resp = await client.get(f"{self.base_url}/health")
                    if resp.status_code == 200:
                        return self.base_url
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.05)

        await self.stop()
        raise TimeoutError(f"Timed out waiting for Managed MCP proxy /health on {self.base_url}")

    async def stop(self) -> None:
        server = self._server
        task = self._task
        self._server = None
        self._task = None
        try:
            if server is not None:
                server.should_exit = True
            if task is not None:
                with contextlib.suppress(asyncio.CancelledError, TimeoutError, BaseException):
                    await asyncio.wait_for(task, timeout=5.0)
                if not task.done():
                    task.cancel()
                    with contextlib.suppress(BaseException):
                        await task
        finally:
            await self.runtime.close()

    async def __aenter__(self) -> ManagedMCPProxy:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.stop()


async def serve_mcp_proxy(
    *,
    upstream: UpstreamServerSpec,
    policy: ProxyPolicySpec,
    audit_log_path: Path,
    probe_dir: Path | None = None,
    transport: MCPTransport = "stdio",
    host: str = "127.0.0.1",
    port: int = 8766,
    stateless: bool = False,
    json_response: bool = False,
    allowed_hosts: Sequence[str] | None = None,
    allowed_origins: Sequence[str] | None = None,
    downstream_auth_token: str | None = None,
    run_id: str | None = None,
    target_name: str = "proxied-target",
) -> None:
    """Serve `probebox proxy-mcp` over stdio, Streamable-HTTP, SSE, or combined HTTP."""
    if policy.mode == "observe":
        print(f"WARNING: {OBSERVE_MODE_WARNING}", file=sys.stderr)
    elif policy.mode == "audit_readonly":
        print(f"INFO: {AUDIT_READONLY_BOUNDARY_NOTE}", file=sys.stderr)

    runtime = MCPProxyRuntime(
        upstream=upstream,
        policy=policy,
        audit_log_path=audit_log_path,
        probe_dir=probe_dir,
        run_id=run_id,
        target_name=target_name,
    )

    if transport == "stdio":
        # Strictly reserve stdout for JSON-RPC frames in stdio mode
        logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
        server = _create_proxy_server(runtime, enable_notifications=True)
        try:
            async with stdio_server() as (read_stream, write_stream):
                await server.run(
                    read_stream,
                    write_stream,
                    server.create_initialization_options(),
                )
        finally:
            await runtime.close()
        return

    app = create_mcp_proxy_http_app(
        runtime,
        transport=transport,
        host=host,
        stateless=stateless,
        json_response=json_response,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        downstream_auth_token=downstream_auth_token,
    )
    config = uvicorn.Config(app, host=host, port=port, log_level="info")
    uvicorn_server = uvicorn.Server(config)
    try:
        try:
            await uvicorn_server.serve()
        except SystemExit as exc:
            if exc.code not in (None, 0):
                raise RuntimeError(
                    f"MCP proxy HTTP server failed to start on {host}:{port} (exit code {exc.code})."
                ) from exc
    finally:
        await runtime.close()
