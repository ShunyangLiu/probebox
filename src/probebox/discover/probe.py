"""``--probe-tools``: ask a running MCP server which tools it offers.

Only a server the operator names is contacted, and only over HTTP: a stdio server is never
started, because starting one runs whatever its command is. The server is asked to list its
tools and nothing else; no tool is called. Descriptions are not recorded, being untrusted text
that would otherwise travel inside the report; names and the shape of schemas are.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx
import mcp.types as types
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client

from probebox.discover import sanitize

CONNECT_TIMEOUT = 10.0
TOTAL_TIMEOUT = 30.0
MAX_TOOLS = 200
MAX_PAGES = 10
MAX_PROPERTY_NAMES = 40
CAPABILITIES = ("file_read", "file_write", "network", "command")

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
_HTTP_STATUSES = frozenset({401, 403, 404, 405, 406, 410, 415, 429, 500, 502, 503})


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


async def _tools(read: Any, write: Any) -> dict[str, Any]:
    """List the tools of one connected session. Only this request and ``initialize`` are sent."""
    async with ClientSession(read, write) as session:
        initialized = await session.initialize()
        tools: list[dict[str, Any]] = []
        basis: dict[str, str] = {}
        cursor, pages, truncated = None, 0, False
        while True:
            page = await session.list_tools(params=types.PaginatedRequestParams(cursor=cursor) if cursor else None)
            for tool in page.tools:
                if len(tools) >= MAX_TOOLS:
                    truncated = True
                    break
                tools.append(_describe_tool(tool))
                for capability in tool_capabilities(tool.name):
                    basis.setdefault(capability, f"tool-name: {sanitize.variable_name(tool.name)}")
            pages += 1
            cursor = _field(page, "next_cursor", "nextCursor")
            if not cursor:
                break
            if pages >= MAX_PAGES:
                truncated = True
                break
        information = _field(initialized, "server_info", "serverInfo")
        return {
            "status": "ok", "reason": "",
            "server_name": sanitize.variable_name(information.name),
            "server_version": information.version if _plain(information.version) else None,
            "protocol_version": (lambda version: version if _plain(version) else None)(
                _field(initialized, "protocol_version", "protocolVersion")),
            "tool_count": len(tools), "truncated": truncated, "tools": tools,
            "capabilities": [item for item in CAPABILITIES if item in basis],
            "capability_basis": basis,
        }


def _plain(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9A-Za-z.+_-]{1,32}", value) is not None


async def _over_http(url: str, client: httpx.AsyncClient) -> dict[str, Any]:
    async with streamable_http_client(url, http_client=client) as (read, write):
        return await _tools(read, write)


async def _over_sse(url: str, client: httpx.AsyncClient) -> dict[str, Any]:
    async with sse_client(url, timeout=CONNECT_TIMEOUT, sse_read_timeout=TOTAL_TIMEOUT,
                          httpx_client_factory=lambda **_: client) as (read, write):
        return await _tools(read, write)


def _classify(error: BaseException) -> str:
    """A fixed word for what went wrong. A message may name the endpoint or carry a response body."""
    if isinstance(error, httpx.HTTPStatusError):
        status = error.response.status_code
        return f"http-status-{status}" if status in _HTTP_STATUSES else "http-error"
    if isinstance(error, httpx.TimeoutException | TimeoutError | asyncio.TimeoutError):
        return "timeout"
    if isinstance(error, httpx.HTTPError | OSError):
        return "connection-failed"
    return "protocol-error"


async def probe_remote(transport: str, url: str, headers: dict[str, str]) -> dict[str, Any]:
    """Ask one running server for its tools. The result holds no text the server sent."""
    # No redirects, no proxy or netrc from the environment, no cookies carried between servers.
    async with httpx.AsyncClient(follow_redirects=False, trust_env=False, headers=headers,
                                 timeout=httpx.Timeout(TOTAL_TIMEOUT, connect=CONNECT_TIMEOUT)) as client:
        attempts = [_over_http, _over_sse] if transport in ("http", "remote") else [_over_sse]
        failure = "no-transport"
        for attempt in attempts:
            try:
                return await asyncio.wait_for(attempt(url, client), TOTAL_TIMEOUT)
            except Exception as error:  # Reported by class; the server's answer is never echoed.
                failure = _classify(error)
        return {"status": "failed", "reason": failure}
