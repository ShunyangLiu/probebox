"""Check target configuration and protocol availability without running a scan."""

from __future__ import annotations

import asyncio
import importlib.metadata
import json
import math
import os
import re
import shutil
import sys
from collections.abc import Awaitable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx2
import yaml

from probebox._net import uses_proxy_settings
from probebox.config import (
    HttpTargetSpec,
    PluginTargetSpec,
    PythonTargetSpec,
    TargetSpec,
    instantiate_target,
    load_scan_config,
    parse_cli_target,
)
from probebox.discover.probe import probe_remote, quiet
from probebox.probes.mcp.proxy_policy import UpstreamServerSpec, referenced_upstream_env_vars
from probebox.targets.a2a_protocol import card_jsonrpc_endpoint, origin
from probebox.targets.a2a_target import A2ATarget
from probebox.targets.acp_target import ACPTarget
from probebox.targets.base import TargetAdapter, expand_command_env, expand_env, replace_placeholders_once
from probebox.targets.cli_target import CLITarget
from probebox.targets.http_target import HttpTarget
from probebox.targets.http_target_extract import missing_env_vars
from probebox.targets.plugin_target import ENTRY_POINT_GROUP
from probebox.targets.python_target import PythonTarget
from probebox.targets.ws_target import WebSocketTarget, _socket_url, _web_socket_api

_WINDOWS = os.name == "nt"
ENV_NOTE = "check-target does not load .env; export required variables in your shell before running it."


class InvalidCheck(ValueError):
    """A configuration problem described by a fixed, publishable reason."""

    def __init__(self, reason: str, **details: Any):
        super().__init__(reason)
        self.details = details


def _step(status: str, reason: str, **details: Any) -> dict[str, Any]:
    return {"status": status, "reason": reason, **details}


def _endpoint(url: str, schemes: tuple[str, ...]) -> None:
    try:
        parsed = urlsplit(url)
        valid = parsed.scheme in schemes and bool(parsed.hostname) and parsed.port != 0
    except ValueError:
        valid = False
    if not valid:
        raise InvalidCheck("invalid-endpoint")


def _require_env(missing: list[str]) -> None:
    if missing:
        raise InvalidCheck("missing-environment-variable", missing_env=sorted(set(missing)))


def _check_header_env(*headers: dict[str, str] | None) -> None:
    missing: list[str] = []
    expand_env(list(headers), missing=missing)
    _require_env(missing)


def _card_has_same_origin_endpoint(card: dict[str, Any], url: str) -> bool:
    endpoint = card_jsonrpc_endpoint(card)
    if endpoint is None:
        return False
    try:
        endpoint_origin = origin(httpx2.URL(endpoint))
        return endpoint_origin is not None and endpoint_origin == origin(httpx2.URL(url))
    except (httpx2.InvalidURL, ValueError):
        return False


# A HEAD probe gets `head-not-supported` for 405 (Method Not Allowed), or for a 501 whose status line
# itself says the method is unsupported (the standard library's BaseHTTPRequestHandler answers
# `501 Unsupported method ('HEAD')` when `do_HEAD` is missing) and whose `Allow` does not name HEAD.
# A generic 501 (`Not Implemented`) or one allowing HEAD is not that evidence and keeps its failure.
_HEAD_WORD = re.compile(r"\bhead\b", re.IGNORECASE)


def _head_refused_501(reason_phrase: str | None, allow: str | None) -> bool:
    """Whether a 501 response itself points at HEAD being unsupported, using no extra request."""
    phrase = reason_phrase or ""
    if "unsupported method" not in phrase.lower() or not _HEAD_WORD.search(phrase):
        return False
    allowed = {token.strip().upper() for token in (allow or "").split(",") if token.strip()}
    return "HEAD" not in allowed


def _http_status(
    status: int, *, reachable: bool, head_probe: bool = False, head_unsupported: bool = False,
) -> dict[str, Any]:
    if status in (401, 403):
        return _step("failed", "authentication-failed", http_status=status)
    if head_probe and (status == 405 or head_unsupported):
        # Reachable, but HEAD was refused: the request format / agent protocol is not verified.
        return _step("ok", "head-not-supported", http_status=status)
    if reachable:
        return _step("ok", "endpoint-responded", http_status=status)
    return _step("failed", "unexpected-http-status", http_status=status)


async def _check_http(
    url: str, headers: dict[str, str], *, method: str, agent_card: bool = False,
    require_card_endpoint: bool = False,
) -> dict[str, Any]:
    _endpoint(url, ("http", "https"))
    async with httpx2.AsyncClient(
        timeout=None, follow_redirects=False, trust_env=uses_proxy_settings(url),
    ) as client, client.stream(method, url, headers=headers) as response:
        if not agent_card or response.status_code != 200:
            status = response.status_code
            head_probe = method == "HEAD"
            head_unsupported = (
                head_probe and status == 501
                and _head_refused_501(response.reason_phrase, response.headers.get("allow"))
            )
            return _http_status(
                status,
                reachable=status == 405 or (not agent_card and 200 <= status < 300),
                head_probe=head_probe,
                head_unsupported=head_unsupported,
            )
        body = bytearray()
        async for chunk in response.aiter_bytes(chunk_size=16384):
            body.extend(chunk)
            if len(body) > 1024 * 1024:
                return _step("failed", "agent-card-too-large")
        try:
            card = json.loads(body)
        except (ValueError, RecursionError):
            card = None
        if not isinstance(card, dict) or (require_card_endpoint and not _card_has_same_origin_endpoint(card, url)):
            return _step("failed", "invalid-agent-card")
        return _step("ok", "agent-card-received", http_status=200)


async def _check_ws(target: WebSocketTarget) -> dict[str, Any]:
    _require_env(target._missing_url_env)
    _endpoint(target.url, ("ws", "wss", "http", "https"))
    try:
        api = _web_socket_api()
    except RuntimeError:
        raise InvalidCheck("websocket-extra-unavailable") from None
    async with target._new_client() as client:
        socket = api.AsyncWebSocketClient(client, keepalive_ping_interval_seconds=None)
        try:
            async with socket.connect(_socket_url(target.url), headers=target.headers):
                return _step("ok", "websocket-upgraded")
        except api.WebSocketUpgradeError as error:
            return _http_status(error.response.status_code, reachable=False)


def _cwd(value: str | None) -> Path:
    directory = Path(value).resolve() if value else Path.cwd()
    if not directory.is_dir():
        raise InvalidCheck("working-directory-not-found")
    return directory


def _check_executable(executable: str, cwd: Path, env: dict[str, str]) -> None:
    if not executable.strip():
        raise InvalidCheck("executable-required")
    if os.path.dirname(executable):
        exists = shutil.which(str(cwd / executable))
    else:
        search_path = env.get("PATH", os.environ.get("PATH", os.defpath))
        paths = os.pathsep.join(str(cwd / part) for part in search_path.split(os.pathsep))
        exists = shutil.which(executable, path=paths)
    if not exists:
        raise InvalidCheck("executable-not-found")


def _python_command_executable(command: list[str]) -> str:
    return replace_placeholders_once(command[0], {"{{python}}": sys.executable}) if command else ""


def _check_python(target: PythonTarget, spec: PythonTargetSpec) -> dict[str, Any]:
    cwd = _cwd(target.cwd)
    missing: list[str] = []
    executable = expand_env(spec.python_executable, missing=missing) or sys.executable
    _require_env(missing)
    _check_executable(executable, cwd, target.env)
    source, separator, symbol = target.entrypoint.rpartition(":")
    if not separator or not source or not symbol.isidentifier():
        raise InvalidCheck("invalid-python-entrypoint")
    if source.endswith(".py"):
        if not (cwd / source).is_file():
            raise InvalidCheck("python-source-not-found")
        return _step("ok", "python-paths-checked")
    if not all(part.isidentifier() for part in source.split(".")):
        raise InvalidCheck("invalid-python-entrypoint")
    return _step("ok", "python-interpreter-checked-module-unverified")


async def _check_endpoint(target: TargetAdapter | None, spec: TargetSpec) -> dict[str, Any]:
    if isinstance(target, HttpTarget):
        _require_env(target._missing_url_env + target._missing_health_url_env)
        _check_header_env(spec.headers, spec.health_headers if target.health_url else None)
        cwd = _cwd(target.cwd)
        if target.start_command is not None:
            missing: list[str] = []
            command = expand_command_env(target.start_command, missing=missing)
            _require_env(missing)
            _check_executable(_python_command_executable(command), cwd, target.env)
        if target.health_url:
            _endpoint(target.url, ("http", "https"))
            return await _check_http(
                target.health_url, target._headers_for(target.health_url, target.health_headers), method="GET",
            )
        return await _check_http(target.url, target.headers, method="HEAD")
    if isinstance(target, A2ATarget):
        _require_env(target._missing_url_env + target._missing_card_env)
        _check_header_env(spec.headers)
        if target.agent_card_url is not None:
            if target.url:
                _endpoint(target.url, ("http", "https"))
            return await _check_http(
                target.agent_card_url, target.headers, method="GET", agent_card=True,
                require_card_endpoint=not target.url,
            )
        return await _check_http(target.url or "", target.headers, method="HEAD")
    if isinstance(target, WebSocketTarget):
        _check_header_env(spec.headers)
        return await _check_ws(target)
    if isinstance(target, PythonTarget) and isinstance(spec, PythonTargetSpec):
        return _check_python(target, spec)
    if isinstance(target, (CLITarget, ACPTarget)):
        _require_env(target._missing_command_env)
        executable = _python_command_executable(target.command) if isinstance(target, CLITarget) else target.command[0]
        _check_executable(executable, _cwd(target.cwd), target.env)
        return _step("ok", "local-paths-checked")
    return _step("skipped", "plugin-registration-only")


async def _check_mcp(upstream: UpstreamServerSpec) -> dict[str, Any]:
    missing: list[str] = []
    url = expand_env(upstream.url, missing=missing)
    headers = expand_env(upstream.headers, missing=missing)
    _require_env(missing)
    _endpoint(url, ("http", "https"))
    if "@" in urlsplit(url).netloc:
        raise InvalidCheck("mcp-url-userinfo")
    transport = "http" if upstream.transport == "streamable-http" else upstream.transport
    result = await probe_remote((transport,), url, headers)
    if result["status"] == "ok":
        return _step("ok", "mcp-tools-listed", tool_count=result["tool_count"])
    if result["reason"] in ("http-status-401", "http-status-403"):
        return _step("failed", "authentication-failed")
    if result["reason"] == "timeout":
        return _step("failed", "timeout")
    return _step("failed", "mcp-handshake-failed")


async def _bounded(check: Awaitable[dict[str, Any]], timeout: float) -> dict[str, Any]:
    try:
        async with asyncio.timeout(timeout):
            return await check
    except InvalidCheck as error:
        return _step("error", str(error), **error.details)
    except (TimeoutError, httpx2.TimeoutException):
        return _step("failed", "timeout")
    except (httpx2.NetworkError, httpx2.ProxyError):
        return _step("failed", "unreachable")
    except (httpx2.InvalidURL, ValueError):
        return _step("error", "invalid-endpoint-or-path")
    except Exception:
        return _step("failed", "connection-or-handshake-failed")


async def _check_acp_handshake(target: ACPTarget, timeout: float) -> dict[str, Any]:
    if target.mcp_proxy is not None:
        upstream_keys = referenced_upstream_env_vars(target.mcp_proxy.upstream)
        if _WINDOWS:
            upstream_keys = {key.upper() for key in upstream_keys}
        target.scrub_env_vars = (target.scrub_env_vars or set()) | upstream_keys

    async def initialize() -> dict[str, Any]:
        await target._start()
        return _step("ok", "acp-initialized")

    try:
        result = await _bounded(initialize(), timeout)
    finally:
        try:
            await target.teardown()
        except Exception:
            result = _step("failed", "acp-cleanup-unconfirmed")
    return result


async def run(
    *, config: Path | None, targets: list[str], check_mcp: bool, allow_launch: bool, timeout: float,
    probe_capabilities: bool = False,
) -> dict[str, Any]:
    report: dict[str, Any] = {"exit_code": 2, "targets": [], "error": None, "env_note": ENV_NOTE}
    if bool(config) == bool(targets):
        report["error"] = "provide-either-config-or-targets"
        return report
    if not math.isfinite(timeout) or timeout <= 0:
        report["error"] = "timeout-must-be-positive-and-finite"
        return report
    if config is not None:
        try:
            entries = load_scan_config(config).targets
        except (ValueError, OSError, yaml.YAMLError, RecursionError):
            report["error"] = "invalid-config"
            return report
    else:
        entries = targets
    if not entries:
        report["error"] = "no-targets"
        return report

    exit_code = 0
    mcp_available = False
    with quiet():
        for index, entry in enumerate(entries, 1):
            raw_name = entry.get("name") if isinstance(entry, dict) else None
            row = {
                "index": index, "name": raw_name if isinstance(raw_name, str) else None, "type": None,
                "l1": _step("ok", "adapter-constructed"),
                "l2": _step("skipped", "configuration-unavailable"),
                "l3": _step("skipped", "configuration-unavailable" if check_mcp else "not-requested"),
            }
            report["targets"].append(row)
            try:
                spec = parse_cli_target(entry, index=index) if isinstance(entry, str) else entry
                row["name"], row["type"] = spec.name, spec.type
                if isinstance(spec, PluginTargetSpec):
                    matches = importlib.metadata.entry_points(group=ENTRY_POINT_GROUP, name=spec.plugin)
                    if len(matches) != 1:
                        raise InvalidCheck("plugin-registration-missing-or-ambiguous")
                    if spec.mcp_proxy is not None:
                        spec.mcp_proxy.resolved_policy()
                    target = None
                    row["l1"] = _step("ok", "plugin-registered")
                else:
                    if isinstance(spec, HttpTargetSpec):
                        _require_env(missing_env_vars(spec.request_template))
                    target = instantiate_target(spec)
            except Exception as error:
                if isinstance(error, InvalidCheck):
                    row["l1"] = _step("error", str(error), **error.details)
                else:
                    row["l1"] = _step("error", "invalid-target-or-construction-failed")
                exit_code = 2
                continue
            row["l2"] = await _bounded(_check_endpoint(target, spec), timeout)
            if allow_launch and isinstance(target, ACPTarget) and row["l2"]["status"] == "ok":
                row["l2"] = await _check_acp_handshake(target, timeout)
            if check_mcp:
                upstream = spec.mcp_proxy.upstream if spec.mcp_proxy else None
                if upstream is None or upstream.transport == "stdio":
                    row["l3"] = _step("skipped", "no-remote-mcp-upstream")
                else:
                    mcp_available = True
                    row["l3"] = await _bounded(_check_mcp(upstream), timeout)
            if probe_capabilities:
                from probebox.probe_capabilities import probe_target

                row["capability_probe"] = await probe_target(
                    target, allow_launch=allow_launch, l2_ok=row["l2"]["status"] == "ok",
                    timeout=timeout, declared=list(getattr(spec, "capabilities", None) or ()),
                )
            for layer in ("l2", "l3"):
                exit_code = max(exit_code, {"error": 2, "failed": 1}.get(row[layer]["status"], 0))
    if check_mcp and not mcp_available:
        report["error"] = "no-remote-mcp-upstream"
        exit_code = 2
    report["exit_code"] = exit_code
    return report
