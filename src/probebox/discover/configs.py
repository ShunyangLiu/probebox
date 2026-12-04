"""Readers for each client's MCP configuration.

A reader only locates server entries in a file and validates that each is shaped like a server.
It keeps nothing verbatim: what a report may say about an entry is decided afterwards by the
sanitized asset model. An entry that does not make sense is reported as not scanned, not guessed
at. Locations in evidence are by position (``mcpServers[3]``), never by the configured name.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from typing import Any

from probebox.discover import sanitize

# How a stated transport is reported. HTTP without further detail is one class.
_TRANSPORTS = {"stdio": "stdio", "http": "http", "streamable-http": "http", "streamable_http": "http",
               "streamablehttp": "http", "sse": "sse"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_OPENCODE_ENV = re.compile(r"(?<!\$)\{env:([A-Za-z_][A-Za-z0-9_]*)\}")


class Invalid(Exception):
    """The file is not in the format its location claims, or could not be decoded."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class Entry:
    """One server as the configuration states it, positioned by index."""

    name: str
    pointer: str
    body: dict[str, Any]
    scope: str = "user"  # Overridden for servers that apply to one project only.
    project: str | None = None  # That project's path, for such servers.


@dataclass
class Parsed:
    entries: list[Entry] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)  # {"pointer": ..., "reason": ...}
    inputs: list[dict[str, Any]] = field(default_factory=list)  # Prompted inputs a URL may refer to.


def decode(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise Invalid("not-utf8") from error


def _outside_strings(text: str, cut: Callable[[int], int | None]) -> str:
    """``text`` with what ``cut`` removes taken out of it, wherever that is outside a string.

    ``cut`` is given the index of a character outside any string and returns where to continue,
    or None to keep the character. Inside a string every character is kept: a comma or the marks
    of a comment mean something else there.
    """
    out: list[str] = []
    index, length = 0, len(text)
    in_string = False
    while index < length:
        char = text[index]
        if in_string:
            out.append(char)
            if char == "\\" and index + 1 < length:
                out.append(text[index + 1])
                index += 2
                continue
            if char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            index += 1
            continue
        following = cut(index)
        if following is None:
            out.append(char)
            index += 1
        else:
            index = following
    return "".join(out)


def _without_comments(text: str) -> str:
    """JSON with comments and trailing commas: what people are allowed to write in an editor."""
    def cut_comment(index: int, source: str = text) -> int | None:
        if source.startswith("//", index):
            end = source.find("\n", index)
            return len(source) if end < 0 else end
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            return len(source) if end < 0 else end + 2
        return None

    def cut_trailing_comma(index: int, source: str) -> int | None:
        if source[index] != ",":
            return None
        following = index + 1
        while following < len(source) and source[following] in " \t\r\n":
            following += 1
        # A comma is dropped only where nothing follows it but the end of what it separates.
        return index + 1 if following >= len(source) or source[following] in "}]" else None

    no_comments = _outside_strings(text, cut_comment)
    return _outside_strings(no_comments, lambda index: cut_trailing_comma(index, no_comments))


def load_json(data: bytes, *, comments: bool = False) -> Any:
    text = decode(data)
    try:
        return json.loads(_without_comments(text) if comments else text)
    except RecursionError as error:
        raise Invalid("nested-too-deeply") from error
    except json.JSONDecodeError as error:
        # Only the position is reported: the message quotes the document.
        raise Invalid(f"invalid-json-line-{error.lineno}") from error
    except ValueError as error:
        # E.g. Python's integer string conversion digit limit (CVE-2020-10735 safeguard).
        raise Invalid("invalid-json") from error


def _document(data: bytes, *, comments: bool = False) -> dict[str, Any]:
    document = load_json(data, comments=comments)
    if not isinstance(document, dict):
        raise Invalid("not-an-object")
    return document


def _entries(table: Any, prefix: str, reason: str) -> Parsed:
    """The server entries of one mapping, by position."""
    if not isinstance(table, dict):
        raise Invalid(reason)
    result = Parsed()
    for index, (name, body) in enumerate(table.items()):
        pointer = f"{prefix}[{index}]"
        if isinstance(name, str) and isinstance(body, dict):
            result.entries.append(Entry(name, pointer, body))
        else:
            result.skipped.append({"pointer": pointer, "reason": "not-an-object"})
    return result


def parse_mcp_servers(data: bytes, *, comments: bool = False, table: str = "mcpServers",
                      server_url: bool = False) -> Parsed:
    """Read the common ``mcpServers`` table and client-specific field aliases."""
    result = _entries(_document(data, comments=comments).get(table, {}), table, "mcp-servers-not-an-object")
    for entry in result.entries:
        body = entry.body
        _normalize_disabled(body)
        http_url = body.get("httpUrl")
        if isinstance(http_url, str) and http_url.strip() and body.get("command") is None:
            body["url"] = http_url
            body.setdefault("type", "http")
        alias = body.get("serverUrl") if server_url else None
        if isinstance(alias, str) and alias.strip() and body.get("command") is None:
            body.setdefault("url", alias)
    return result


def _normalize_disabled(body: dict[str, Any]) -> None:
    if isinstance(body.get("disabled"), bool):
        body.setdefault("enabled", not body["disabled"])


def parse_claude_code_user(data: bytes) -> Parsed:
    """Claude Code's ``~/.claude.json``: user servers, and servers of particular projects."""
    document = _document(data)
    result = _entries(document.get("mcpServers", {}), "mcpServers", "mcp-servers-not-an-object")
    projects = document.get("projects")
    if projects is not None and not isinstance(projects, dict):
        result.skipped.append({"pointer": "projects", "reason": "not-an-object"})
        return result
    for index, (project, record) in enumerate(projects.items() if projects else ()):
        servers = record.get("mcpServers") if isinstance(record, dict) else None
        if not isinstance(servers, dict) or not servers:
            continue
        local = _entries(servers, f"projects[{index}].mcpServers", "mcp-servers-not-an-object")
        for entry in local.entries:
            # These run only for that project; the project is kept as a path, labelled later.
            entry.scope, entry.project = "local", project if isinstance(project, str) else None
        result.entries.extend(local.entries)
        result.skipped.extend(local.skipped)
    return result


def load_toml(data: bytes) -> dict[str, Any]:
    """A TOML document, as Codex writes its configuration."""
    try:
        return tomllib.loads(decode(data))
    except RecursionError as error:
        raise Invalid("nested-too-deeply") from error
    except (tomllib.TOMLDecodeError, ValueError) as error:
        raise Invalid("invalid-toml") from error


def parse_codex_toml(data: bytes) -> Parsed:
    """Codex CLI's ``~/.codex/config.toml``: ``[mcp_servers.<name>]`` tables."""
    return _entries(load_toml(data).get("mcp_servers", {}), "mcp_servers", "mcp-servers-not-a-table")


def parse_vscode(data: bytes) -> Parsed:
    """VS Code's ``mcp.json``: ``servers``, plus the ``inputs`` a server's URL may refer to."""
    document = _document(data, comments=True)
    result = _entries(document.get("servers", {}), "servers", "servers-not-an-object")
    inputs = document.get("inputs", [])
    if isinstance(inputs, list):
        for item in inputs:
            if isinstance(item, dict) and isinstance(item.get("id"), str):
                result.inputs.append({"id": sanitize.variable_name(item["id"]),
                                      "password": item.get("password") is True})
    return result


def parse_zed(data: bytes) -> Parsed:
    return _entries(_document(data, comments=True).get("context_servers", {}),
                    "context_servers", "context-servers-not-an-object")


def _mcp_table(data: bytes) -> dict[str, Any]:
    table = _document(data, comments=True).get("mcp", {})
    if not isinstance(table, dict):
        raise Invalid("mcp-not-an-object")
    return table


def is_opencode_disable_override(body: dict[str, Any]) -> bool:
    return len(body) == 1 and body.get("enabled") is False


def parse_opencode(data: bytes) -> Parsed:
    table = _mcp_table(data)
    nested = table.get("servers")
    if (isinstance(nested, dict) and not isinstance(nested.get("type"), str)
            and not is_opencode_disable_override(nested)):
        result = _entries(nested, "mcp.servers", "mcp-servers-not-an-object")
    else:
        result = _entries(table, "mcp", "mcp-not-an-object")
    for entry in result.entries:
        body = entry.body
        if body.get("type") == "local":
            body["type"] = "stdio"
            if "environment" in body:
                body.setdefault("env", body["environment"])
        elif body.get("type") == "remote":
            del body["type"]
        _normalize_disabled(body)
        if isinstance(body.get("url"), str):
            body["url"] = _OPENCODE_ENV.sub(r"${\1}", body["url"])
        for field_name in ("headers", "env"):
            values = body.get(field_name)
            if isinstance(values, dict):
                for key, value in values.items():
                    if isinstance(value, str):
                        values[key] = _OPENCODE_ENV.sub(r"${\1}", value)
    return result


def parse_openclaw(data: bytes) -> Parsed:
    return _entries(_mcp_table(data).get("servers", {}), "mcp.servers", "mcp-servers-not-an-object")


def _normalize_copilot_body(body: dict[str, Any]) -> None:
    _normalize_disabled(body)
    if body.get("type") == "local":
        body["type"] = "stdio"
    elif body.get("type") == "remote":
        del body["type"]
    http_url = body.get("httpUrl")
    if isinstance(http_url, str) and http_url.strip() and body.get("command") is None:
        body["url"] = http_url
        body.setdefault("type", "http")


def parse_copilot_mcp(data: bytes, *, bare: bool = False) -> Parsed:
    """GitHub Copilot's ``mcp-config.json`` and the ``.mcp.json`` an extension or plugin ships: a
    ``mcpServers`` or a ``servers`` table, comments allowed, and ``local`` for a stdio server. A
    project file of Copilot CLI may also name its servers at the top level, which ``bare`` allows."""
    document = _document(data, comments=True)
    if "mcpServers" in document:
        result = _entries(document["mcpServers"], "mcpServers", "mcp-servers-not-an-object")
    elif "servers" in document:
        result = _entries(document["servers"], "servers", "servers-not-an-object")
    else:
        result = _entries(document, "", "mcp-servers-not-an-object") if bare else Parsed()
    for entry in result.entries:
        _normalize_copilot_body(entry.body)
    inputs = document.get("inputs", [])
    if isinstance(inputs, list):
        for item in inputs:
            if isinstance(item, dict) and isinstance(item.get("id"), str):
                result.inputs.append({"id": sanitize.variable_name(item["id"]),
                                      "password": item.get("password") is True})
    return result


def parse_claude_managed_mcp(data: bytes) -> Parsed:
    """Claude Code ``managed-settings.json``: optional ``managedMcpServers`` and ``mcpServers``."""
    document = _document(data)
    result = Parsed()
    for table_name in ("managedMcpServers", "mcpServers"):
        if table_name not in document:
            continue
        parsed = _entries(document[table_name], table_name, "mcp-servers-not-an-object")
        for entry in parsed.entries:
            _normalize_disabled(entry.body)
        result.entries.extend(parsed.entries)
        result.skipped.extend(parsed.skipped)
    return result


PARSERS = {"claude-code-user": parse_claude_code_user, "mcp-servers": parse_mcp_servers,
           "mcp-servers-jsonc": partial(parse_mcp_servers, comments=True),
           "antigravity-mcp": partial(parse_mcp_servers, server_url=True),
           "amp-mcp": partial(parse_mcp_servers, comments=True, table="amp.mcpServers"),
           "codex-toml": parse_codex_toml, "vscode-servers": parse_vscode, "zed-context-servers": parse_zed,
           "opencode-mcp": parse_opencode, "openclaw-mcp": parse_openclaw,
           "copilot-mcp": parse_copilot_mcp, "copilot-project-mcp": partial(parse_copilot_mcp, bare=True),
           "extension-mcp": parse_copilot_mcp,
           "claude-managed-mcp": parse_claude_managed_mcp}


def server_name(raw: str, index: int) -> str:
    """A server's name as configured when it is a plain name; otherwise a stable stand-in."""
    return raw if _NAME.fullmatch(raw) and not sanitize.secret_like(raw) else f"server-{index + 1}"


def _scalars(value: Any) -> list[str] | None:
    """A list of numbers and strings as strings; anything else is not usable."""
    if isinstance(value, list) and all(isinstance(item, (str, int, float)) and not isinstance(item, bool)
                                      for item in value):
        return [str(item) for item in value]
    return None


def transport_of(body: dict[str, Any]) -> str:
    raw_type = body.get("type")
    raw_transport = body.get("transport")
    if raw_type is not None and raw_transport is not None:
        left = _TRANSPORTS.get(raw_type.lower(), "unknown") if isinstance(raw_type, str) else "unknown"
        right = _TRANSPORTS.get(raw_transport.lower(), "unknown") if isinstance(raw_transport, str) else "unknown"
        if left != right:
            return "ambiguous"
        return left
    stated = raw_type if raw_type is not None else raw_transport
    if stated is not None:
        return _TRANSPORTS.get(stated.lower(), "unknown") if isinstance(stated, str) else "unknown"
    has_command = body.get("command") is not None
    has_url = isinstance(body.get("url"), str) and bool(body["url"].strip())
    if has_command and has_url:
        return "ambiguous"
    if has_command:
        return "stdio"
    return "remote" if has_url else "unknown"


def command_of(body: dict[str, Any]) -> list[str] | None:
    """``command`` and ``args`` as one argument list, or None when the configuration is not usable."""
    command, args = body.get("command"), body.get("args")
    arguments = _scalars(args) if args is not None else []
    if arguments is None:
        return None
    if isinstance(command, list):
        program = _scalars(command)
        return None if program is None else program + arguments
    if not isinstance(command, str) or not command.strip():
        return None
    return [command] + arguments


def is_usable(body: dict[str, Any]) -> bool:
    """Whether the entry unambiguously states either a command or a URL, in a readable form."""
    if transport_of(body) == "ambiguous":
        return False
    has_command = body.get("command") is not None
    has_url = isinstance(body.get("url"), str) and bool(body["url"].strip())
    if has_command and has_url:
        return False
    if has_command:
        return command_of(body) is not None
    return has_url
