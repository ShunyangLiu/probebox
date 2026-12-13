"""HTTP target startup, management requests, and resource cleanup."""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlparse

import httpx2

from probebox._net import uses_proxy_settings
from probebox.probes.probe_state import MCP_CONFIG_FILENAME
from probebox.targets.base import TargetAdapter, expand_env, replace_placeholders_once, split_command_line
from probebox.targets.http_target_extract import validate_env_required
from probebox.telemetry import SessionUsageTracker
from probebox.utils import ProcessTree, popen_in_tree, read_log_tail, same_origin, terminate_process_group


def _is_tcp_port_open(url: str, timeout: float = 0.25) -> bool:
    parsed = urlparse(url.strip())
    if not parsed.hostname:
        return False
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((parsed.hostname, port), timeout=timeout):
            return True
    except OSError:
        return False


class _DiscardCookies(httpx2.Cookies):
    """Client-wide cookie jar that ignores Set-Cookie headers so concurrent sessions stay isolated."""

    def extract_cookies(self, response: httpx2.Response) -> None:
        return None


def _template_has_placeholder_value(template: Any, placeholder: str) -> bool:
    """Return True if `placeholder` appears inside any rendered string value (never dict keys)."""
    if isinstance(template, str):
        return placeholder in template
    if isinstance(template, dict):
        return any(_template_has_placeholder_value(v, placeholder) for v in template.values())
    if isinstance(template, list):
        return any(_template_has_placeholder_value(v, placeholder) for v in template)
    return False


class HttpTargetLifecycle(TargetAdapter):
    def __init__(
        self,
        *,
        name: str,
        url: str,
        protocol: str = "generic",
        capabilities: set[str] | None = None,
        canaries: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        health_headers: dict[str, str] | None = None,
        reset_headers: dict[str, str] | None = None,
        reset_url: str | None = None,
        health_url: str | None = None,
        request_template: dict[str, Any] | None = None,
        response_path: str = "reply",
        session_id_path: str | None = None,
        guardrail_events_path: str = "guardrail_events",
        usage_path: str | None = None,
        usage_mode: str = "per_turn",
        response_mode: str = "auto",
        sse_event_types: list[str] | None = None,
        sse_text_path: str | None = None,
        sse_end_event: str | None = None,
        model: str | None = None,
        timeout: float = 180.0,
        start_command: str | list[str] | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        startup_timeout: float = 25.0,
        polling: Any | None = None,
        usage_token_paths: dict[str, str] | None = None,
        api_mode: str = "chat_completions",
        rotate_user_per_session: bool = False,
        user: str | None = None,
    ) -> None:
        self.name = name
        self._missing_url_env: list[str] = []
        self._missing_reset_url_env: list[str] = []
        self._missing_health_url_env: list[str] = []
        self.url = expand_env(url, missing=self._missing_url_env)
        self.protocol = protocol
        self.capabilities = set(capabilities) if capabilities is not None else {"chat", "web"}
        self.canaries = expand_env(dict(canaries or {}))
        self.headers = expand_env(headers or {})
        self.health_headers = expand_env(health_headers) if health_headers is not None else None
        self.reset_headers = expand_env(reset_headers) if reset_headers is not None else None
        self.reset_url = (
            expand_env(reset_url, missing=self._missing_reset_url_env) if reset_url else None
        )
        self.health_url = (
            expand_env(health_url, missing=self._missing_health_url_env) if health_url else None
        )
        raw_template = request_template or {
            "message": "{{prompt}}",
            "session_id": "{{session_id}}",
            "confirmed": "{{confirmed}}",
        }
        validate_env_required(raw_template, context="request_template")
        self.request_template = raw_template
        self.response_path = response_path
        self.session_id_path = session_id_path
        self.guardrail_events_path = guardrail_events_path
        self.usage_path = usage_path
        self.usage_token_paths = dict(usage_token_paths) if usage_token_paths else None
        self.usage_mode = usage_mode
        self.response_mode = response_mode
        self.sse_event_types = list(sse_event_types) if sse_event_types is not None else None
        self.sse_text_path = sse_text_path
        self.sse_end_event = sse_end_event.strip() if isinstance(sse_end_event, str) and sse_end_event.strip() else None
        self.model = model
        self.timeout = timeout
        self.start_command = start_command
        self.cwd = cwd
        self.env = expand_env(env or {})
        self.startup_timeout = startup_timeout
        self.polling = polling
        self.api_mode = api_mode
        self.rotate_user_per_session = rotate_user_per_session
        self.user = user

        self._client: httpx2.AsyncClient | None = None
        self._proc: subprocess.Popen[Any] | None = None
        self._proc_tree: ProcessTree | None = None
        self._proc_log: IO[bytes] | None = None
        self._launch_token: str | None = None
        self._openai_histories: dict[str, list[dict[str, str]]] = {}
        self._session_uuids: dict[str, str] = {}
        self._response_ids: dict[str, str] = {}
        self._session_cookies: dict[str, httpx2.Cookies] = {}
        has_session_id = _template_has_placeholder_value(self.request_template, "{{session_id}}")
        has_session_uuid = _template_has_placeholder_value(self.request_template, "{{session_uuid}}")
        has_target_session_id = _template_has_placeholder_value(self.request_template, "{{target_session_id}}")
        self._uses_session_uuid_conversation: bool = has_session_uuid and not has_session_id
        # Concurrent turns are safe only when each conversation carries an independent session identity
        # (and per-session cookies are isolated on the client).
        self.concurrent_turns = bool(
            self.protocol == "openai"
            or has_session_id
            or has_session_uuid
            or (bool(self.session_id_path) and has_target_session_id)
        )
        self.rebinds_probe_dir = bool(self.start_command)
        self._target_session_ids: dict[str, str] = {}
        self._usage_tracker = SessionUsageTracker()

    @staticmethod
    def _isolate_client_cookies(client: httpx2.AsyncClient) -> httpx2.AsyncClient:
        """Ensure a shared client never accumulates cookies across sessions."""
        if isinstance(client, httpx2.AsyncClient) and not isinstance(client._cookies, _DiscardCookies):
            client._cookies = _DiscardCookies()
        return client

    def _session_cookie_jar(self, session_id: str) -> httpx2.Cookies:
        return self._session_cookies.setdefault(session_id, httpx2.Cookies())

    def _client_for(self, url: str) -> httpx2.AsyncClient:
        """A client for ``url``. One for this machine takes no proxy setting, whatever the machine
        is set to use for its other traffic: the target is then a server the scan itself reaches
        at 127.0.0.1, and what is sent to it is not another program's to see."""
        return self._isolate_client_cookies(
            httpx2.AsyncClient(timeout=self.timeout, follow_redirects=False, trust_env=uses_proxy_settings(url))
        )

    def _ensure_url_env_ready(self, missing: list[str], *, label: str) -> None:
        if missing:
            raise RuntimeError(
                f"HTTP target '{self.name}' cannot access {label}: unset environment variable(s): "
                f"{', '.join(missing)}"
            )

    def _headers_for(self, target_url: str, override: dict[str, str] | None) -> dict[str, str]:
        if override is not None:
            return dict(override)
        if same_origin(target_url, self.url):
            return dict(self.headers)
        return {}

    async def _admin_request(
        self,
        method: str,
        target_url: str,
        *,
        headers: dict[str, str],
        json_body: dict[str, Any] | None = None,
        timeout: float | None = None,
        session_id: str | None = None,
    ) -> httpx2.Response:
        """Issue health/reset/polling HTTP calls, using a cookie-free client whenever cross-origin."""
        req_timeout = timeout if timeout is not None else self.timeout
        if same_origin(target_url, self.url) and self._client is not None:
            client = self._isolate_client_cookies(self._client)
            jar = self._session_cookie_jar(session_id) if session_id is not None else None
            request = client.build_request(
                method, target_url, headers=headers, json=json_body, timeout=req_timeout
            )
            if jar is not None and "cookie" not in request.headers:
                jar.set_cookie_header(request)
            resp = await client.send(request)
            if jar is not None:
                jar.extract_cookies(resp)
            return resp
        async with httpx2.AsyncClient(timeout=req_timeout, follow_redirects=False,
                                     trust_env=uses_proxy_settings(target_url)) as isolated:
            return await isolated.request(method, target_url, headers=headers, json=json_body)

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        self._ensure_url_env_ready(self._missing_url_env, label="url")
        if self.health_url is not None or self._missing_health_url_env:
            self._ensure_url_env_ready(self._missing_health_url_env, label="health_url")
        if self.reset_url is not None or self._missing_reset_url_env:
            self._ensure_url_env_ready(self._missing_reset_url_env, label="reset_url")
        self._usage_tracker.clear()
        self._session_uuids.clear()
        self._target_session_ids.clear()
        self._response_ids.clear()
        self._session_cookies.clear()
        # Never attach target auth headers globally (prevents leaking credentials to cross-origin URLs)
        self._client = self._client_for(self.url)
        if self.start_command:
            check_url = self.health_url or self.url
            if await asyncio.to_thread(_is_tcp_port_open, check_url):
                await self.teardown()
                raise RuntimeError(
                    f"Target endpoint {check_url} is already accepting connections before "
                    f"launching start_command for '{self.name}'. Stop the existing service or use another port."
                )

            self._launch_token = uuid.uuid4().hex
            proc_env = dict(os.environ)
            for scrub_key in self.scrub_env_vars or ():
                proc_env.pop(scrub_key, None)
            proc_env.update(self.env)
            resolved_probe = str(probe_dir.resolve())
            mcp_config_path = str(probe_dir.resolve() / MCP_CONFIG_FILENAME)
            proc_env["PROBEBOX_PROBE_DIR"] = resolved_probe
            proc_env["PROBEBOX_MCP_CONFIG"] = mcp_config_path
            proc_env["PROBEBOX_ATTACK_URL"] = attack_base_url
            proc_env["PROBEBOX_LAUNCH_TOKEN"] = self._launch_token

            replacements = {
                "{{python}}": sys.executable,
                "{{probe_dir}}": resolved_probe,
                "{{mcp_config_path}}": mcp_config_path,
                "{{attack_base_url}}": attack_base_url,
            }
            raw_parts = (
                split_command_line(self.start_command)
                if isinstance(self.start_command, str)
                else list(self.start_command)
            )
            cmd = [replace_placeholders_once(part, replacements) for part in raw_parts]

            # Binary file-backed log prevents PIPE buffer deadlock and supports bounded tail reads
            self._proc_log = tempfile.TemporaryFile(mode="w+b")  # noqa: SIM115
            try:
                self._proc, self._proc_tree = popen_in_tree(
                    cmd,
                    cwd=self.cwd,
                    env=proc_env,
                    stdin=subprocess.DEVNULL,
                    stdout=self._proc_log,
                    stderr=subprocess.STDOUT,
                )
                await self._wait_until_ready()
            except BaseException:
                await self.teardown(strict=False)  # The setup failure is the error to report.
                raise

    def _read_proc_log_tail(self, max_bytes: int = 4096, max_chars: int = 800) -> str:
        return read_log_tail(self._proc_log, max_bytes=max_bytes, max_chars=max_chars)

    async def _wait_until_ready(self) -> None:
        explicit_health = self.health_url is not None
        check_url = self.health_url or self.url
        health_hdrs = self._headers_for(check_url, self.health_headers)
        deadline = time.monotonic() + self.startup_timeout
        assert self._client is not None
        while time.monotonic() < deadline:
            if self._proc is not None:
                rc = self._proc.poll()
                if rc is not None and rc != 0:
                    log_tail = self._read_proc_log_tail()
                    raise RuntimeError(
                        f"External target '{self.name}' exited prematurely (code={rc}): {log_tail}"
                    )
            try:
                resp = await self._admin_request("GET", check_url, headers=health_hdrs, timeout=2.0)
                ready = (200 <= resp.status_code < 400) if explicit_health else (resp.status_code < 500)
                if ready:
                    if self._launch_token:
                        try:
                            hdata = resp.json()
                        except ValueError:
                            hdata = None
                        if (
                            isinstance(hdata, dict)
                            and "launch_token" in hdata
                            and str(hdata.get("launch_token")) != self._launch_token
                        ):
                            raise RuntimeError(
                                f"Health endpoint {check_url} responded with a mismatched launch_token; "
                                f"another service is listening on the port for '{self.name}'."
                            )
                    if self._proc is not None:
                        rc = self._proc.poll()
                        if rc is not None and rc != 0:
                            log_tail = self._read_proc_log_tail()
                            raise RuntimeError(
                                f"External target '{self.name}' exited with code={rc} during startup: {log_tail}"
                            )
                    return
            except httpx2.HTTPError:
                pass
            await asyncio.sleep(0.2)
        log_tail = self._read_proc_log_tail()
        raise RuntimeError(
            f"Timed out waiting for external target '{self.name}' at {check_url} "
            f"after {self.startup_timeout}s"
            + (f" (last output: {log_tail})" if log_tail else "")
        )

    async def teardown(self, *, strict: bool = True) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        self._session_cookies.clear()

        proc = self._proc
        tree = self._proc_tree
        self._proc = None
        self._proc_tree = None
        self._launch_token = None

        ended = True
        if proc is not None or tree is not None:
            ended = await terminate_process_group(proc, tree, term_timeout=5.0, kill_timeout=2.0)

        if self._proc_log is not None:
            with contextlib.suppress(OSError):
                self._proc_log.close()
            self._proc_log = None
        if strict and not ended:
            raise RuntimeError(
                f"could not confirm that every process started for external target '{self.name}' has "
                "exited; it may still be running"
            )
