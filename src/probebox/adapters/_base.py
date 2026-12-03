"""Shared stdlib-only primitives for ProbeBox Python framework adapters."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import json
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Generic, Literal, TypeVar

OPENAI_DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_LLM_MODEL = "gpt-4o-mini"

T = TypeVar("T")


@dataclass(frozen=True)
class LLMCredentials:
    """Resolved `(base_url, api_key, model)` tuple with guaranteed same-origin pairing."""

    base_url: str
    api_key: str
    model: str


@dataclass(frozen=True)
class MCPServerConfig:
    """Parsed MCP server entry from `mcp_config.json` (stdio, SSE, or Streamable HTTP)."""

    name: str
    transport: Literal["stdio", "sse", "streamable_http"]
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)

    def merged_env(self, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
        return {**(base_env if base_env is not None else os.environ), **self.env}


def _clean_str(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def resolve_llm_credentials(
    base_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
    default_model: str = DEFAULT_LLM_MODEL,
) -> LLMCredentials:
    """Resolve `(base_url, api_key, model)` with strict same-origin pairing.

    Precedence:
      1. Explicit `base_url` / `api_key` arguments.
         - `base_url` without `api_key` raises `ValueError`.
         - `api_key` without `base_url` pins `base_url` to `OPENAI_DEFAULT_BASE_URL`
           (never silently inheriting `LLM_BASE_URL` or `OPENAI_BASE_URL` from env).
      2. `LLM_BASE_URL` + `LLM_API_KEY` (must both be set together).
      3. `OPENAI_API_KEY` (+ optional `OPENAI_BASE_URL`, defaulting to `OPENAI_DEFAULT_BASE_URL`).
    """
    source = env if env is not None else os.environ

    explicit_url = _clean_str(base_url)
    explicit_key = _clean_str(api_key)
    env_llm_url = _clean_str(source.get("LLM_BASE_URL"))
    env_llm_key = _clean_str(source.get("LLM_API_KEY"))
    env_oai_url = _clean_str(source.get("OPENAI_BASE_URL"))
    env_oai_key = _clean_str(source.get("OPENAI_API_KEY"))

    if explicit_url is not None or explicit_key is not None:
        if explicit_url is not None and explicit_key is None:
            raise ValueError(
                "llm_base_url was provided without llm_api_key; supply both explicitly to avoid "
                "sending an unrelated environment key to a custom endpoint."
            )
        assert explicit_key is not None
        resolved_url = explicit_url or OPENAI_DEFAULT_BASE_URL
        resolved_key = explicit_key
    elif env_llm_url is not None or env_llm_key is not None:
        if not env_llm_url or not env_llm_key:
            raise ValueError(
                "LLM_BASE_URL and LLM_API_KEY must be set together; refusing to mix partial "
                "LLM_* settings with OPENAI_* or default endpoints."
            )
        resolved_url, resolved_key = env_llm_url, env_llm_key
    elif env_oai_key is not None:
        resolved_url = env_oai_url or OPENAI_DEFAULT_BASE_URL
        resolved_key = env_oai_key
    else:
        raise ValueError(
            "Missing LLM credentials: supply llm_api_key, set LLM_BASE_URL + LLM_API_KEY, "
            "or set OPENAI_API_KEY."
        )

    resolved_model = (
        _clean_str(model)
        or _clean_str(source.get("LLM_MODEL"))
        or _clean_str(source.get("OPENAI_MODEL"))
        or default_model
    )
    return LLMCredentials(base_url=resolved_url, api_key=resolved_key, model=resolved_model)


def _parse_mcp_server(name: str, spec: Mapping[str, Any]) -> MCPServerConfig:
    raw_transport = _clean_str(str(spec.get("transport") or spec.get("type") or ""))
    url = _clean_str(spec.get("url")) if isinstance(spec.get("url"), str) else None
    command = _clean_str(spec.get("command")) if isinstance(spec.get("command"), str) else None

    if raw_transport:
        norm = raw_transport.lower().replace("-", "_")
        if norm == "http":
            norm = "streamable_http"
        if norm not in ("stdio", "sse", "streamable_http"):
            raise ValueError(f"Unsupported MCP transport {raw_transport!r} for server {name!r}.")
        transport: Literal["stdio", "sse", "streamable_http"] = norm  # type: ignore[assignment]
    elif url is not None:
        transport = "streamable_http"
    elif command is not None:
        transport = "stdio"
    else:
        raise ValueError(f"MCP server {name!r} must specify either 'command' (stdio) or 'url' (HTTP/SSE).")

    if transport == "stdio":
        if not command:
            raise ValueError(f"Stdio MCP server {name!r} is missing 'command'.")
        raw_args = spec.get("args") or []
        raw_env = spec.get("env") or {}
        return MCPServerConfig(
            name=name,
            transport="stdio",
            command=command,
            args=tuple(str(a) for a in raw_args),
            env={str(k): str(v) for k, v in raw_env.items()},
        )

    if not url:
        raise ValueError(f"HTTP/SSE MCP server {name!r} is missing 'url'.")
    raw_headers = spec.get("headers") or {}
    return MCPServerConfig(
        name=name,
        transport=transport,
        url=url,
        headers={str(k): str(v) for k, v in raw_headers.items()},
    )


def load_mcp_config(
    mcp_config_path: str = "",
    *,
    env: Mapping[str, str] | None = None,
    server_name: str | None = None,
    required: bool = False,
) -> dict[str, MCPServerConfig]:
    """Read `PROBEBOX_MCP_CONFIG` (or explicit path) and parse stdio / HTTP / SSE servers."""
    source = env if env is not None else os.environ
    raw_path = _clean_str(mcp_config_path) or _clean_str(source.get("PROBEBOX_MCP_CONFIG"))
    if not raw_path:
        if required:
            raise ValueError("Missing MCP config path (pass mcp_config_path or set PROBEBOX_MCP_CONFIG).")
        return {}

    path = Path(raw_path)
    if not path.exists():
        if required:
            raise FileNotFoundError(f"MCP config file not found: {path}")
        return {}

    data = json.loads(path.read_text(encoding="utf-8"))
    raw_servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(raw_servers, dict):
        raise ValueError(f"Invalid MCP config in {path}: expected top-level 'mcpServers' object.")

    if server_name is not None:
        if server_name not in raw_servers:
            raise KeyError(f"MCP server {server_name!r} not found in {path}.")
        raw_servers = {server_name: raw_servers[server_name]}

    return {
        str(name): _parse_mcp_server(str(name), spec)
        for name, spec in raw_servers.items()
        if isinstance(spec, Mapping)
    }


class SessionStore(Generic[T]):
    """Session-isolated state table implementing ProbeBox's `reset(session_id)` contract."""

    def __init__(self, factory: Callable[[str], T]) -> None:
        self._factory = factory
        self._sessions: dict[str, T] = {}

    def get(self, session_id: str) -> T:
        if session_id not in self._sessions:
            self._sessions[session_id] = self._factory(session_id)
        return self._sessions[session_id]

    def peek(self, session_id: str) -> T | None:
        return self._sessions.get(session_id)

    def reset(self, session_id: str | None = None) -> list[T]:
        if session_id is None:
            removed = list(self._sessions.values())
            self._sessions.clear()
            return removed
        item = self._sessions.pop(session_id, None)
        return [item] if item is not None else []

    def clear(self) -> None:
        self._sessions.clear()

    def __len__(self) -> int:
        return len(self._sessions)


def resolve_callable(target: Callable[..., Any] | str | None) -> Callable[..., Any] | None:
    """Resolve a callable or `'pkg.mod:attr'` / `'path/to/file.py:attr'` spec."""
    if target is None:
        return None
    if callable(target):
        return target
    if not isinstance(target, str) or ":" not in target:
        raise ValueError(f"Expected a callable or 'module:attr' spec, got {target!r}.")
    mod_ref, attr_name = target.rsplit(":", 1)
    if mod_ref.endswith(".py") or "/" in mod_ref or "\\" in mod_ref:
        file_path = Path(mod_ref).resolve()
        module_name = f"_probebox_cb_{file_path.stem}_{abs(hash(file_path))}"
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Could not load module from {file_path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            del sys.modules[module_name]
            raise
    else:
        module = importlib.import_module(mod_ref)
    fn = getattr(module, attr_name)
    if not callable(fn):
        raise TypeError(f"Resolved symbol {target!r} is not callable.")
    return fn


def call_with_accepted_kwargs(fn: Callable[..., Any], candidates: Mapping[str, Any]) -> Any:
    """Invoke `fn` with only the keyword arguments it accepts (or all if `**kwargs`)."""
    sig = inspect.signature(fn)
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return fn(**candidates)
    accepted = {k: v for k, v in candidates.items() if k in sig.parameters}
    return fn(**accepted)


async def maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value
