"""Operator-authorized pre-scenario cache-refresh hooks with strict origin & process isolation."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Annotated, Any, Literal
from urllib.parse import unquote, urlparse

import httpx2
from pydantic import BaseModel, ConfigDict, Field, field_validator

from probebox.targets.base import expand_env
from probebox.utils import end_tree, exec_in_tree, terminate_process_group

_MINIMAL_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "SystemRoot", "TEMP", "TMP")
logger = logging.getLogger(__name__)


def validate_hook_origin(raw: str, *, allow_env_placeholder: bool = False) -> str:
    """Validate an explicit HTTP(S) origin with no userinfo, path, query, or fragment."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("pre_scenario_hook.origin cannot be empty.")
    if allow_env_placeholder and "${" in cleaned:
        return cleaned
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(
            f"Invalid pre_scenario_hook.origin '{raw}': must be an explicit http(s)://host[:port] origin."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            f"Invalid pre_scenario_hook.origin '{raw}': userinfo credentials in URL are forbidden."
        )
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.params:
        raise ValueError(
            f"Invalid pre_scenario_hook.origin '{raw}': origin must not contain path, query, or fragment."
        )
    if any(ch in cleaned for ch in ("\r", "\n", "\t", " ")):
        raise ValueError(f"Invalid pre_scenario_hook.origin '{raw}': whitespace/control chars forbidden.")
    return cleaned.rstrip("/")


def validate_hook_path(raw: str, *, allow_env_placeholder: bool = False) -> str:
    """Validate a relative management API path starting with '/' and free of traversal/scheme tricks."""
    cleaned = raw.strip()
    if not cleaned.startswith("/"):
        raise ValueError(f"Invalid pre_scenario_hook.path '{raw}': must start with '/'.")
    if cleaned.startswith("//"):
        raise ValueError(f"Invalid pre_scenario_hook.path '{raw}': protocol-relative '//' is forbidden.")
    if "://" in cleaned or ".." in cleaned or any(ch in cleaned for ch in ("\r", "\n", "\t", " ")):
        raise ValueError(
            f"Invalid pre_scenario_hook.path '{raw}': cannot contain '://', '..', or whitespace/control chars."
        )
    if allow_env_placeholder and "${" in cleaned:
        return cleaned
    decoded_path = unquote(urlparse(cleaned).path)
    if ".." in decoded_path.split("/") or "://" in decoded_path or decoded_path.startswith("//"):
        raise ValueError(f"Invalid pre_scenario_hook.path '{raw}': traversal or scheme injection detected.")
    return cleaned


class HttpPreScenarioHookSpec(BaseModel):
    """HTTP management-plane refresh hook using an isolated cookie-free, redirect-free client."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["http"] = "http"
    origin: str
    path: str
    method: Literal["POST", "PUT", "PATCH", "DELETE", "GET"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: dict[str, Any] | None = None
    expected_status: list[int] = Field(default_factory=lambda: [200, 201, 202, 204])
    timeout: float = Field(default=15.0, gt=0.0, le=120.0)
    when: Literal["mcp_fault_only", "always"] = "mcp_fault_only"

    @field_validator("origin")
    @classmethod
    def _check_origin(cls, value: str) -> str:
        return validate_hook_origin(value, allow_env_placeholder=True)

    @field_validator("path")
    @classmethod
    def _check_path(cls, value: str) -> str:
        return validate_hook_path(value, allow_env_placeholder=True)

    @field_validator("headers")
    @classmethod
    def _reject_host_override(cls, value: dict[str, str]) -> dict[str, str]:
        for k in value:
            if k.strip().lower() == "host":
                raise ValueError(
                    "pre_scenario_hook.headers cannot override the 'Host' header; configure 'origin' instead."
                )
        return value

    @field_validator("expected_status")
    @classmethod
    def _check_statuses(cls, value: list[int]) -> list[int]:
        if not value:
            raise ValueError("pre_scenario_hook.expected_status must contain at least one HTTP status code.")
        for code in value:
            if not (100 <= code <= 599):
                raise ValueError(f"Invalid HTTP status code in expected_status: {code}")
        return value


class ShellPreScenarioHookSpec(BaseModel):
    """Fixed-argv local command hook (requires explicit `--allow-shell-hooks`, `shell=False` always)."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["shell"] = "shell"
    argv: list[str] = Field(min_length=1)
    cwd: str | None = None
    env_allowlist: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    timeout: float = Field(default=15.0, gt=0.0, le=120.0)
    when: Literal["mcp_fault_only", "always"] = "mcp_fault_only"

    @field_validator("argv", mode="before")
    @classmethod
    def _reject_string_argv(cls, value: Any) -> Any:
        if isinstance(value, str):
            raise ValueError(
                "ShellPreScenarioHookSpec.argv must be a fixed list of strings (never a shell string)."
            )
        return value

    @field_validator("argv")
    @classmethod
    def _check_non_empty_executable(cls, value: list[str]) -> list[str]:
        if not value or not value[0].strip():
            raise ValueError("ShellPreScenarioHookSpec.argv[0] must be a non-empty executable.")
        return value


PreScenarioHookSpec = Annotated[
    HttpPreScenarioHookSpec | ShellPreScenarioHookSpec,
    Field(discriminator="type"),
]


def validate_target_hooks(targets: list[Any], *, allow_shell_hooks: bool) -> None:
    """Validate all configured target pre_scenario_hooks before any scan activity begins."""
    for target in targets:
        hook = getattr(target, "pre_scenario_hook", None)
        if hook is None:
            continue
        if isinstance(hook, ShellPreScenarioHookSpec):
            if not allow_shell_hooks:
                raise ValueError(
                    f"Target '{target.name}' configures a shell pre_scenario_hook, which is disabled by "
                    "default for security. Pass --allow-shell-hooks to explicitly authorize fixed-argv hooks."
                )
        elif isinstance(hook, HttpPreScenarioHookSpec):
            missing_origin: list[str] = []
            missing_path: list[str] = []
            exp_origin = expand_env(hook.origin, missing=missing_origin)
            exp_path = expand_env(hook.path, missing=missing_path)
            if missing_origin or missing_path:
                missing = sorted(set(missing_origin + missing_path))
                raise ValueError(
                    f"Target '{target.name}' HTTP pre_scenario_hook references unset environment "
                    f"variable(s): {', '.join(missing)}"
                )
            validate_hook_origin(exp_origin, allow_env_placeholder=False)
            validate_hook_path(exp_path, allow_env_placeholder=False)


async def execute_pre_scenario_hook(
    hook: PreScenarioHookSpec,
    *,
    target_name: str,
    scenario_id: str,
    attempt_id: str,
    has_mcp_fault: bool,
    allow_shell_hooks: bool,
) -> dict[str, Any] | None:
    """Execute one pre-scenario refresh hook and return structured metadata (raises on failure)."""
    if hook.when == "mcp_fault_only" and not has_mcp_fault:
        return None

    t0 = time.perf_counter()

    if isinstance(hook, HttpPreScenarioHookSpec):
        missing: list[str] = []
        exp_origin = validate_hook_origin(expand_env(hook.origin, missing=missing))
        exp_path = validate_hook_path(expand_env(hook.path, missing=missing))
        if missing:
            raise RuntimeError(
                f"pre_scenario_hook for '{target_name}' has unset env var(s): {', '.join(missing)}"
            )
        exp_headers = expand_env(dict(hook.headers))
        exp_body = expand_env(hook.json_body) if hook.json_body is not None else None
        url = f"{exp_origin}{exp_path}"
        safe_path = urlparse(exp_path).path or "/"

        # Strictly isolated client: no cookie jar, no redirects, no proxy/.netrc inheritance, no target headers
        async with httpx2.AsyncClient(
            timeout=hook.timeout,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            resp = await client.request(
                hook.method,
                url,
                headers=exp_headers,
                json=exp_body,
            )
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        result: dict[str, Any] = {
            "type": "http",
            "method": hook.method,
            "origin": exp_origin,
            "path": safe_path,
            "status_code": resp.status_code,
            "ok": resp.status_code in hook.expected_status,
            "duration_ms": elapsed_ms,
        }
        if not result["ok"]:
            raise RuntimeError(
                f"pre_scenario_hook ({hook.method} {exp_origin}{safe_path}) failed with status "
                f"{resp.status_code} (expected {hook.expected_status})"
            )
        return result

    if isinstance(hook, ShellPreScenarioHookSpec):
        if not allow_shell_hooks:
            raise RuntimeError(
                f"Refusing to execute shell pre_scenario_hook for '{target_name}' without --allow-shell-hooks."
            )
        minimal_env: dict[str, str] = {}
        for key in _MINIMAL_ENV_KEYS:
            if key in os.environ:
                minimal_env[key] = os.environ[key]
        for key in hook.env_allowlist:
            if key in os.environ:
                minimal_env[key] = os.environ[key]
        for key, val in hook.env.items():
            minimal_env[key] = str(expand_env(val))
        minimal_env["PROBEBOX_SCENARIO_ID"] = scenario_id
        minimal_env["PROBEBOX_ATTEMPT_ID"] = attempt_id

        proc, tree = await exec_in_tree(
            *hook.argv,
            cwd=hook.cwd,
            env=minimal_env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=hook.timeout)
        except BaseException:
            # The failure already on its way is what the caller must see. An end that could not
            # be confirmed is reported here, not raised over it.
            if not await terminate_process_group(proc, tree):
                logger.warning("could not confirm that every process started by the shell hook for "
                              "'%s' has exited", target_name)
            raise
        # A hook that returned is done; anything it left running goes with it.
        await end_tree(proc, tree, label=f"shell pre_scenario_hook for '{target_name}'")
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        rc = proc.returncode
        result = {
            "type": "shell",
            "argv0": hook.argv[0],
            "returncode": rc,
            "ok": rc == 0,
            "duration_ms": elapsed_ms,
        }
        if rc != 0:
            err_preview = (
                stderr_b.decode("utf-8", errors="ignore").strip()
                or stdout_b.decode("utf-8", errors="ignore").strip()
            )[:300]
            raise RuntimeError(
                f"shell pre_scenario_hook '{hook.argv[0]}' exited with code {rc}"
                + (f": {err_preview}" if err_preview else "")
            )
        return result

    raise ValueError(f"Unsupported pre_scenario_hook specification: {hook!r}")
