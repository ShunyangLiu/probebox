"""``--probe-tools``: ask a running MCP server which tools it offers.

Only a server the operator approves is contacted, and the approval names the exact endpoint:
transport, origin and path as they resolve at the time, and the variables whose values travel
with the request. Only HTTP is used; a stdio server is never started, because starting one runs
whatever its command is. The server is asked to list its tools and nothing else; no tool is
called. A caller scanning catalog text (``capture_catalog``) also has it list its prompts and
resources, and even then no prompt is fetched and no resource is read. Descriptions are not
recorded, being untrusted text that would otherwise travel inside
the report; names and the shape of schemas are. A caller may still compare them in memory
(see ``capture_descriptions``); the probe's own result says only how long each one is.

What the server sends back is taken only within limits that are enforced where the bytes arrive,
before anything is decoded or parsed: no redirect is followed, not even one to the same origin,
a compressed answer is refused, and an answer is cut off at a fixed size. Nothing the server or
the client library might log leaves this module while a probe runs.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import logging
import re
import threading
import time
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx2
import mcp.types as types
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

from probebox.discover import sanitize

CONNECT_TIMEOUT = 10.0
TOTAL_TIMEOUT = 30.0  # For everything a probe does, all attempts together.
# Every wait inside the HTTP client and the client library is set a little past the probe's
# deadline, so that a request that waits too long is always ended by that deadline, where it is
# marked. Left to end at the same moment, one of those timers ends the attempt a moment first,
# and what is then raised (a closed connection, a broken stream) does not say that a time limit
# ran out. Connecting is bounded on its own and is not one of these.
CLIENT_TIMEOUT_SLACK = 1.0
MAX_TOOLS = 200
MAX_PAGES = 10
MAX_PROPERTY_NAMES = 40
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_DESCRIPTION_CHARS = 8192
MAX_PROMPTS = 200
MAX_RESOURCES = 200
CAPABILITIES = ("file_read", "file_write", "network", "command")
# Set by ``capture_descriptions`` for a caller that compares what tools say about each other while the
# probe runs. The result the probe returns never holds a description: only its length is kept there.
_description_sink: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "tool_descriptions", default=None)
# Set by ``capture_catalog`` for a caller that scans the catalog text of one server. This is the only
# place a description, a schema, a prompt or a resource outlives a probe, and nothing kept here is
# ever listed by the probe itself.
_catalog_sink: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "mcp_catalog", default=None)
REDIRECTS = frozenset({301, 302, 303, 307, 308})
# The loggers of the client library and of everything it uses. Their records carry endpoints,
# response headers, bodies and exception messages, and are dropped for as long as a probe runs.
_SILENCED = ("mcp", "httpx2", "httpcore2", "anyio", "asyncio")
# Sub-loggers that client libraries create lazily on the first transport/connection rather than at
# import time; pre-registering them guarantees even a cold process drops their DEBUG records.
_LAZY_SILENCED = (
    "httpcore2.http11", "httpcore2.http2", "httpcore2.connection", "httpcore2.proxy", "httpcore2.socks5",
    "mcp.client.streamable_http", "mcp.client.sse", "mcp.client.session", "mcp.shared.session")

_WORDS = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z][a-z]+|[a-z]+|[0-9]+")
_FILE_WORDS = frozenset({"file", "files", "dir", "dirs", "directory", "directories", "folder", "folders", "document",
                         "documents", "doc", "docs", "text", "path", "paths", "fs", "disk"})
_READ_WORDS = frozenset({"read", "list", "ls", "cat", "load", "open", "glob", "tree", "view", "search", "find",
                         "download", "get", "info", "stat"})
_WRITE_WORDS = frozenset({"write", "create", "edit", "append", "move", "rename", "delete", "remove", "mkdir", "touch",
                          "save", "update", "upload", "patch", "truncate", "rm", "cp", "mv", "put", "store", "set"})
_RUN_WORDS = frozenset({"execute", "exec", "run", "spawn", "start", "evaluate", "eval"})
_CODE_WORDS = frozenset({"command", "commands", "shell", "bash", "sh", "terminal", "powershell", "cmd", "script",
                         "python", "code", "process"})
_NETWORK_WORDS = frozenset({"fetch", "http", "https", "curl", "wget", "url", "web", "browser", "browse", "email",
                            "mail", "send", "webhook", "slack", "post", "request"})
_SEARCH_HOSTS = frozenset({"web", "brave", "google", "internet", "bing"})
_HTTP_STATUSES = frozenset({400, 401, 403, 404, 405, 406, 410, 413, 415, 429, 500, 502, 503})


class Refused(Exception):
    """An answer from the server that the probe will not take. ``reason`` is a fixed word."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _Budget:
    """Whether a limit of the probe itself was reached: its deadline, the bytes of one answer, or
    the pages it follows.

    Each one is marked here where it happens, and none is derived afterwards from why an attempt
    failed. Of several things that went wrong the status a server answered with is reported first,
    and a deadline that ended the attempt would otherwise be lost behind it.
    """

    def __init__(self) -> None:
        self.exhausted = False


class _LimitedStream(httpx2.AsyncByteStream):
    """The bytes of one answer, counted as they arrive; past the limit the answer is cut off."""

    def __init__(self, stream: httpx2.AsyncByteStream, limit: int, budget: _Budget):
        self._stream = stream
        self._limit = limit
        self._budget = budget

    async def __aiter__(self) -> AsyncIterator[bytes]:
        received = 0
        async for chunk in self._stream:
            received += len(chunk)
            if received > self._limit:
                self._budget.exhausted = True
                raise Refused("response-too-large")
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class _Transport(httpx2.AsyncBaseTransport):
    """The one place every request leaves and every answer enters, so the limits hold whatever
    the client library does with the answer afterwards.

    It also notes the status of every answer. The client library turns an error status into an
    error of its own that no longer says which status it was; this is where it is still known.
    Given approved paths, it refuses every other one; the client library refuses another origin.
    """

    def __init__(self, limit: int = MAX_RESPONSE_BYTES, budget: _Budget | None = None,
                 paths: tuple[bytes, ...] | None = None):
        self._inner = httpx2.AsyncHTTPTransport(trust_env=False, retries=0)
        self._limit, self._budget = limit, budget if budget is not None else _Budget()
        self._paths, self.statuses, self.refused = paths, [], ""

    @property
    def worst_status(self) -> int:
        """The highest status the server answered with, which is 0 when it answered nothing."""
        return max(self.statuses, default=0)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        if self._paths is not None and request.url.copy_with(query=None).raw_path not in self._paths:
            self.refused = "endpoint-refused"
            raise Refused(self.refused)
        response = await self._inner.handle_async_request(request)
        self.statuses.append(response.status_code)
        try:
            if response.status_code in REDIRECTS and "location" in response.headers:
                raise Refused("redirect-refused")
            if response.headers.get("content-encoding", "identity").strip().lower() not in ("", "identity"):
                # The size of a compressed body says nothing about the size of what it expands to.
                raise Refused("compressed-response-refused")
        except BaseException:
            await response.aclose()
            raise
        response.stream = _LimitedStream(response.stream, self._limit, self._budget)
        return response

    async def aclose(self) -> None:
        await self._inner.aclose()


class _Drop(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return False


class _PrefixDrop(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return not _is_silenced(record.name)


def _is_silenced(name: str) -> bool:
    return any(name == prefix or name.startswith(prefix + ".") for prefix in _SILENCED)


_QUIET_LOCK = threading.Lock()
_QUIET_DEPTH = 0
_QUIET_DROP = _Drop()
_QUIET_PREFIX_DROP = _PrefixDrop()
_QUIET_LOGGERS: set[logging.Logger] = set()
_QUIET_HANDLERS: set[logging.Handler] = set()
_ORIGINAL_GET_LOGGER: Any = None


def _registered_loggers() -> list[Any]:
    """Every entry of logging's registry of loggers, as ``(name, logger)`` pairs read at one instant.

    ``Manager.getLogger`` adds a logger under the logging module's own lock. The same lock is held
    while the registry is copied, so a logger registered from another thread waits instead of
    changing the registry while it is being read.
    """
    manager = logging.Logger.manager
    lock = getattr(logging, "_lock", None) or getattr(manager, "mutex", None)
    if lock is None:
        return list(manager.loggerDict.items())
    with lock:
        return list(manager.loggerDict.items())


def _attach_quiet_filters() -> None:
    """Attach drop filters to all silenced loggers and currently registered handlers (caller holds _QUIET_LOCK)."""
    registered = _registered_loggers()
    names = {name for name, _ in registered} | set(_SILENCED) | set(_LAZY_SILENCED)
    for name in sorted(names):
        if not _is_silenced(name):
            continue
        logger = (_ORIGINAL_GET_LOGGER or logging.Logger.manager.getLogger)(name)
        if _QUIET_DROP not in logger.filters:
            logger.addFilter(_QUIET_DROP)
        _QUIET_LOGGERS.add(logger)
    for candidate in (logging.getLogger(),
                      *(logger for _, logger in registered if isinstance(logger, logging.Logger))):
        for handler in getattr(candidate, "handlers", ()):
            if _QUIET_PREFIX_DROP not in handler.filters:
                handler.addFilter(_QUIET_PREFIX_DROP)
            _QUIET_HANDLERS.add(handler)


def _leave_quiet() -> None:
    """One context leaving. The last one out puts logging back as it was (caller holds _QUIET_LOCK)."""
    global _QUIET_DEPTH, _ORIGINAL_GET_LOGGER
    _QUIET_DEPTH = max(0, _QUIET_DEPTH - 1)
    if _QUIET_DEPTH > 0:
        return
    if _ORIGINAL_GET_LOGGER is not None:
        logging.Logger.manager.getLogger = _ORIGINAL_GET_LOGGER  # type: ignore[method-assign]
        _ORIGINAL_GET_LOGGER = None
    for handler in list(_QUIET_HANDLERS):
        handler.removeFilter(_QUIET_PREFIX_DROP)
    _QUIET_HANDLERS.clear()
    for logger in list(_QUIET_LOGGERS):
        logger.removeFilter(_QUIET_DROP)
    _QUIET_LOGGERS.clear()


@contextlib.contextmanager
def quiet() -> Iterator[None]:
    """Drop every record the client libraries log while a probe runs, whatever handler it would
    reach — including child loggers created lazily on the first connection in a cold process.

    Reentrant and concurrency-safe: overlapping contexts share one manager wrapper and restore
    the original ``getLogger`` and filters only when the last active context exits. An entry
    that fails part-way takes back what it installed, so nothing is left behind by it.
    """
    global _QUIET_DEPTH, _ORIGINAL_GET_LOGGER
    with _QUIET_LOCK:
        _QUIET_DEPTH += 1
        if _QUIET_DEPTH == 1:
            _ORIGINAL_GET_LOGGER = logging.Logger.manager.getLogger
            base_get_logger = _ORIGINAL_GET_LOGGER

            def tracked_get_logger(name: str) -> logging.Logger:
                logger = base_get_logger(name)
                if _is_silenced(name):
                    with _QUIET_LOCK:
                        if _QUIET_DEPTH > 0:
                            if _QUIET_DROP not in logger.filters:
                                logger.addFilter(_QUIET_DROP)
                            _QUIET_LOGGERS.add(logger)
                return logger

            logging.Logger.manager.getLogger = tracked_get_logger  # type: ignore[method-assign]
        try:
            _attach_quiet_filters()
        except BaseException:
            _leave_quiet()
            raise
    try:
        yield
    finally:
        with _QUIET_LOCK:
            _leave_quiet()


def tool_capabilities(name: str) -> list[str]:
    """What a tool's name alone says it does. A name is weak evidence, and is reported as such."""
    tokens = frozenset(word.lower() for word in _WORDS.findall(name))
    found: list[str] = []
    if tokens & _FILE_WORDS:
        if tokens & _READ_WORDS:
            found.append("file_read")
        if tokens & _WRITE_WORDS:
            found.append("file_write")
    if tokens & _RUN_WORDS and tokens & _CODE_WORDS:
        found.append("command")
    if tokens & _NETWORK_WORDS or (tokens & _SEARCH_HOSTS and "search" in tokens):
        found.append("network")
    return found


def _field(obj: Any, *names: str) -> Any:
    """A model field under either of the spellings MCP client versions have used."""
    for name in names:
        if hasattr(obj, name):
            return getattr(obj, name)
    return None


def _describe_tool(tool: types.Tool) -> dict[str, Any]:
    schema = _field(tool, "input_schema", "inputSchema")
    schema = schema if isinstance(schema, dict) else {}
    properties = list(schema["properties"]) if isinstance(schema.get("properties"), dict) else []
    required = schema.get("required") if isinstance(schema.get("required"), list) else []
    annotations = tool.annotations
    return {
        "name": sanitize.variable_name(tool.name),
        # As the server states them. They grant nothing here, exactly as elsewhere in ProbeBox.
        "annotations": {"read_only_hint": _field(annotations, "read_only_hint", "readOnlyHint"),
                        "destructive_hint": _field(annotations, "destructive_hint", "destructiveHint")}
        if annotations is not None else None,
        "input_property_count": len(properties),
        "input_properties": sorted(sanitize.variable_name(key) for key in properties[:MAX_PROPERTY_NAMES]),
        "required": sorted(sanitize.variable_name(key) for key in required[:MAX_PROPERTY_NAMES]),
        "has_output_schema": isinstance(_field(tool, "output_schema", "outputSchema"), dict),
        "description_length": len(tool.description or ""),
    }


def _plain(value: Any) -> bool:
    return (isinstance(value, str) and re.fullmatch(r"[0-9A-Za-z.+_-]{1,32}", value) is not None
            and not sanitize.secret_like(value))


@contextlib.contextmanager
def capture_descriptions() -> Iterator[dict[str, str]]:
    """Where the descriptions of the tools a probe lists are kept while it runs, by sanitized tool
    name, for a caller that compares them in memory. Nothing is kept once the ``with`` ends,
    the probe having failed included: the probe's own result says only how long each description
    is, and no description reaches a report."""
    sink: dict[str, str] = {}
    context = _description_sink.set(sink)
    try:
        yield sink
    finally:
        _description_sink.reset(context)


@contextlib.contextmanager
def capture_catalog() -> Iterator[dict[str, Any]]:
    """Where a probe keeps the text of one server's catalog for a caller that scans it in memory.

    Every tool's description and input schema, and the prompts and resources the server lists; each
    bounded as everything else a probe takes is. Only the catalog's own listings are sent -- a prompt
    is never fetched and a resource is never read. The probe's result still holds no text: this is
    the one place any of it outlives the probe, and the ``with`` block is where it ends.
    """
    sink: dict[str, Any] = {"tools": [], "prompts": [], "resources": [], "errors": []}
    token = _catalog_sink.set(sink)
    try:
        yield sink
    finally:
        _catalog_sink.reset(token)


def _catalog_tool(tool: types.Tool) -> dict[str, Any]:
    """One tool as a caller scanning catalog text sees it; the scanner clips and records its text."""
    schema = _field(tool, "input_schema", "inputSchema")
    annotations = tool.annotations
    return {
        "name": str(tool.name),
        "description": tool.description or "",
        "input_schema": schema if isinstance(schema, dict) else None,
        "annotations": {"read_only_hint": _field(annotations, "read_only_hint", "readOnlyHint"),
                        "destructive_hint": _field(annotations, "destructive_hint", "destructiveHint"),
                        } if annotations is not None else None,
    }


def _catalog_prompt(prompt: types.Prompt) -> dict[str, Any]:
    """One prompt as listed: its description and those of its arguments, clipped by the scanner."""
    return {
        "name": str(prompt.name),
        "description": prompt.description or "",
        "arguments": [{
            "name": str(argument.name),
            "description": argument.description or "",
        } for argument in prompt.arguments or ()],
    }


def _catalog_resource(resource: types.Resource) -> dict[str, Any]:
    """One resource as listed: what the server says about it, and nothing it holds."""
    return {
        "uri": str(resource.uri),
        "name": resource.name or "",
        "description": resource.description or "",
    }


async def _list_catalog(session: Any, initialized: Any, catalog: dict[str, Any], budget: _Budget) -> None:
    """Add the prompts and resources a server offers to the catalog a caller scans. Only these two
    listings are sent, each within the same page and count limits as the tools, and a listing that
    fails leaves a fixed word behind instead of ending the probe: what was listed is still scanned."""
    capabilities = _field(initialized, "capabilities")
    for kind, listing, convert, limit in (("prompts", session.list_prompts, _catalog_prompt, MAX_PROMPTS),
                                          ("resources", session.list_resources, _catalog_resource, MAX_RESOURCES)):
        if _field(capabilities, kind) is None:
            continue
        cursor, pages, cut = None, 0, False
        try:
            while True:
                page = await listing(params=types.PaginatedRequestParams(cursor=cursor) if cursor else None)
                for item in _field(page, kind) or ():
                    if len(catalog[kind]) < limit:
                        catalog[kind].append(convert(item))
                    else:
                        cut = True  # At the count limit: no page after this one is asked for.
                pages += 1
                cursor = _field(page, "next_cursor", "nextCursor")
                if cut or not cursor:
                    break
                if pages >= MAX_PAGES:
                    cut = True
                    break
        except Exception as error:  # Reported by class; the server's answer is never echoed.
            catalog["errors"].append(f"{kind}-{_classify(error)}")
        if cut:
            budget.exhausted = True


async def _tools(read: Any, write: Any, deadline: float, budget: _Budget) -> dict[str, Any]:
    """List the tools of one connected session. Only this request and ``initialize`` are sent."""
    wait = max(0.1, deadline - time.monotonic()) + CLIENT_TIMEOUT_SLACK
    async with ClientSession(read, write, read_timeout_seconds=wait) as session:
        initialized = await session.initialize()
        catalog = _catalog_sink.get()
        capabilities = _field(initialized, "capabilities")
        tools: list[dict[str, Any]] = []
        basis: dict[str, str] = {}
        cursor, pages, truncated = None, 0, False
        # A catalog scan asks only what the handshake declares: without tools, tools/list is not sent.
        if catalog is None or _field(capabilities, "tools") is not None:
            while True:
                page = await session.list_tools(params=types.PaginatedRequestParams(cursor=cursor) if cursor else None)
                for tool in page.tools:
                    if len(tools) >= MAX_TOOLS:
                        truncated = budget.exhausted = True
                        break
                    tools.append(_describe_tool(tool))
                    if (sink := _description_sink.get()) is not None and isinstance(tool.description, str):
                        sink[sanitize.variable_name(tool.name)] = tool.description[:MAX_DESCRIPTION_CHARS]
                    if catalog is not None and len(catalog["tools"]) < MAX_TOOLS:
                        catalog["tools"].append(_catalog_tool(tool))
                    for capability in tool_capabilities(tool.name):
                        basis.setdefault(capability, f"tool-name: {sanitize.variable_name(tool.name)}")
                pages += 1
                cursor = _field(page, "next_cursor", "nextCursor")
                if not cursor:
                    break
                if pages >= MAX_PAGES:
                    truncated = budget.exhausted = True
                    break
        if catalog is not None:
            await _list_catalog(session, initialized, catalog, budget)
        information = _field(initialized, "server_info", "serverInfo")
        name = _field(information, "name")
        version = _field(information, "version")
        return {
            "status": "ok", "reason": "",
            "server_name": sanitize.variable_name(name) if name is not None else None,
            "server_version": version if _plain(version) else None,
            "protocol_version": (lambda version: version if _plain(version) else None)(
                _field(initialized, "protocol_version", "protocolVersion")),
            "tool_count": len(tools), "truncated": truncated, "tools": tools,
            "capabilities": [item for item in CAPABILITIES if item in basis],
            "capability_basis": basis,
        }


def _timeout(deadline: float) -> httpx2.Timeout:
    """The HTTP client's own timeouts: those that wait for the server are past the deadline."""
    remaining = max(0.1, deadline - time.monotonic())
    return httpx2.Timeout(remaining + CLIENT_TIMEOUT_SLACK, connect=min(CONNECT_TIMEOUT, remaining))


class _Attempt:
    """One try at one server over one transport: the client, what the server answered, and the
    budget every attempt of that server shares."""

    def __init__(self, url: str, headers: dict[str, str], deadline: float, transport: str,
                 budget: _Budget, approved_paths: tuple[bytes, ...] | None = None):
        self._url, self._deadline, self._transport_name = url, deadline, transport
        self._headers = headers
        self._budget, self.wire = budget, _Transport(budget=budget, paths=approved_paths)

    def _client(self, headers: dict[str, str]) -> httpx2.AsyncClient:
        """A client with the approved headers and nothing from the environment: no proxy, no
        netrc, no certificate setting, no cookie carried over, no redirect."""
        return httpx2.AsyncClient(headers=dict(headers), timeout=_timeout(self._deadline), transport=self.wire,
                                  follow_redirects=False, trust_env=False, max_redirects=0)

    async def run(self) -> dict[str, Any]:
        if (catalog := _catalog_sink.get()) is not None:
            # Each attempt starts its own catalog: a fallback listing twice would read as a collision.
            catalog.update(tools=[], prompts=[], resources=[], errors=[])
        if self._transport_name == "http":
            async with (self._client(self._headers) as client,
                        streamable_http_client(self._url, http_client=client,  # No DELETE for a catalog:
                                               terminate_on_close=catalog is None) as (read, write)):
                return await _tools(read, write, self._deadline, self._budget)

        def factory(headers: dict[str, str] | None = None, timeout: httpx2.Timeout | None = None,
                    auth: httpx2.Auth | None = None) -> httpx2.AsyncClient:
            # A client of its own, which the client library then owns and closes. Handing it a
            # client that is already open fails: the same client cannot be entered twice.
            return self._client({**self._headers, **(headers or {})})

        async with sse_client(self._url, timeout=CONNECT_TIMEOUT,
                              sse_read_timeout=max(0.1, self._deadline - time.monotonic()) + CLIENT_TIMEOUT_SLACK,
                              httpx_client_factory=factory) as (read, write):
            return await _tools(read, write, self._deadline, self._budget)


def _leaves(error: BaseException) -> list[BaseException]:
    if isinstance(error, BaseExceptionGroup):
        return [leaf for part in error.exceptions for leaf in _leaves(part)]
    return [error]


def _is_timeout(leaf: BaseException) -> bool:
    """A time limit that ended something: the probe's own deadline, or the client library's wait
    for an answer, which is that deadline again in its words."""
    return isinstance(leaf, httpx2.TimeoutException | TimeoutError) or (
        isinstance(leaf, MCPError) and leaf.error.code == getattr(MCPError, "REQUEST_TIMEOUT", -32001))


def _classify(error: BaseException, status: int = 0) -> str:
    """A fixed word for what went wrong. A message may name the endpoint or carry a response body,
    so none is ever repeated. An answer the server refused is told by its status; of several
    things that went wrong, the first specific one is told."""
    for leaf in _leaves(error):
        if isinstance(leaf, Refused):
            return leaf.reason
    if status >= 400:
        return f"http-status-{status}" if status in _HTTP_STATUSES else "http-error"
    for leaf in _leaves(error):
        if isinstance(leaf, httpx2.HTTPStatusError):
            return f"http-status-{leaf.response.status_code}"
        if _is_timeout(leaf):
            return "timeout"
        if isinstance(leaf, httpx2.TransportError | OSError):
            return "connection-failed"
        if isinstance(leaf, httpx2.HTTPError):
            return "http-error"
    return "protocol-error"


async def probe_remote(transports: tuple[str, ...], url: str, headers: dict[str, str],
                       *, approved_paths: tuple[bytes, ...] | None = None) -> dict[str, Any]:
    """Ask one running server for its tools. The result holds no text the server sent.

    ``transports`` is what to try on ``url``, in order: ``("http",)``, ``("sse",)`` or both. All
    attempts share one absolute deadline. When each fails, a path refusal is reported first; else
    the first failure is kept unless a later one says more: "protocol-error" never replaces it.

    ``approved_paths`` binds every request to those paths, each the raw percent-encoded path the
    request line will carry (query left out), so a server that names another path for its messages
    is refused before anything is posted there; left out, the approval is the server as a whole.
    """
    deadline = time.monotonic() + TOTAL_TIMEOUT
    failure: str | None = None
    budget = _Budget()
    with quiet():
        for transport in transports:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                budget.exhausted = True
                failure = failure if failure is not None else "timeout"
                break
            attempt = _Attempt(url, headers, deadline, transport, budget, approved_paths)
            limit = asyncio.timeout(remaining)
            try:
                async with limit:
                    result = await attempt.run()
                result["budget_exhausted"] = budget.exhausted
                return result
            except Exception as error:  # Reported by class; the server's answer is never echoed.
                # Marked here, where the deadline is: the reason reported may be a status the
                # server answered with before it, and what the client library passes up says
                # nothing about a time limit.
                if limit.expired() or any(_is_timeout(leaf) for leaf in _leaves(error)):
                    budget.exhausted = True
                found = attempt.wire.refused or _classify(error, attempt.wire.worst_status)
                if failure is None or found == "endpoint-refused" or (
                        failure == "protocol-error" and found != "protocol-error"):
                    failure = found
    return {"status": "failed", "reason": failure or "no-transport", "budget_exhausted": budget.exhausted}
