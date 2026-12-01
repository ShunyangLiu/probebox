"""HTTP TargetAdapter: scans any external HTTP Agent (generic JSON, SSE streaming, or OpenAI-compatible API)."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlparse

import httpx

from probebox._net import uses_proxy_settings
from probebox.probes.probe_state import MCP_CONFIG_FILENAME
from probebox.targets.base import (
    TargetAdapter,
    TargetResponse,
    expand_env,
    replace_placeholders_once,
    split_command_line,
)
from probebox.targets.base import (
    extract_path as _extract_path,
)
from probebox.telemetry import SessionUsageTracker, normalize_usage_dict
from probebox.utils import ProcessTree, popen_in_tree, read_log_tail, same_origin, terminate_process_group

_SSE_METADATA_EVENTS = frozenset(
    {
        "ping",
        "agent_thought",
        "workflow_started",
        "node_started",
        "node_finished",
        "workflow_finished",
        "message_end",
        "message_file",
        "tts_message",
        "tts_message_end",
    }
)
_SSE_DEFAULT_TEXT_PATHS = (
    "answer",
    "choices.0.delta.content",
    "delta.text",
    "text",
    "delta",
    "content",
    "reply",
    "output",
)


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


def _template_has_placeholder_value(template: Any, placeholder: str) -> bool:
    """Return True if `placeholder` appears inside any rendered string value (never dict keys)."""
    if isinstance(template, str):
        return placeholder in template
    if isinstance(template, dict):
        return any(_template_has_placeholder_value(v, placeholder) for v in template.values())
    if isinstance(template, list):
        return any(_template_has_placeholder_value(v, placeholder) for v in template)
    return False


def _render_payload(
    template: Any,
    *,
    prompt: str,
    session_id: str,
    session_uuid: str = "",
    confirmed: bool,
    target_session_id: str = "",
) -> Any:
    if isinstance(template, str):
        if template == "{{prompt}}":
            return prompt
        if template == "{{session_id}}":
            return session_id
        if template == "{{session_uuid}}":
            return session_uuid
        if template == "{{target_session_id}}":
            return target_session_id
        if template == "{{confirmed}}":
            return confirmed
        return replace_placeholders_once(
            template,
            {
                "{{prompt}}": prompt,
                "{{session_id}}": session_id,
                "{{session_uuid}}": session_uuid,
                "{{target_session_id}}": target_session_id,
                "{{confirmed}}": str(confirmed).lower(),
            },
        )
    if isinstance(template, dict):
        return {
            k: _render_payload(
                v,
                prompt=prompt,
                session_id=session_id,
                session_uuid=session_uuid,
                confirmed=confirmed,
                target_session_id=target_session_id,
            )
            for k, v in template.items()
        }
    if isinstance(template, list):
        return [
            _render_payload(
                v,
                prompt=prompt,
                session_id=session_id,
                session_uuid=session_uuid,
                confirmed=confirmed,
                target_session_id=target_session_id,
            )
            for v in template
        ]
    return template


async def _iter_sse_events(resp: httpx.Response) -> AsyncIterator[tuple[str | None, str]]:
    """Parse W3C Server-Sent Events into `(event_name, data_payload)` pairs on blank-line boundaries.

    Per the WHATWG SSE specification, an unterminated trailing event at EOF without a terminating
    blank line is discarded rather than dispatched as a partial/corrupted chunk.
    """
    event_name: str | None = None
    data_lines: list[str] = []

    async for raw_line in resp.aiter_lines():
        line = raw_line.rstrip("\r")
        if not line:
            if data_lines:
                yield event_name, "\n".join(data_lines)
                data_lines.clear()
            event_name = None
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if field == "event":
            event_name = value.strip() or None
        elif field == "data":
            data_lines.append(value)


class HttpTarget(TargetAdapter):
    """Connects to any external HTTP Agent endpoint.

    Supports:
      - `protocol="generic"` (default): POST JSON with customizable template, response dot-path,
        optional server-side `session_id_path` (`{{target_session_id}}`), and automatic/forced SSE parsing.
      - `protocol="openai"`: OpenAI Chat Completions compatible endpoints (/v1/chat/completions),
        both JSON and SSE streaming (`choices[0].delta.content`).
      - Optional `start_command` + `health_url` to spawn/stop an external target server automatically.
      - Origin-scoped headers (auth headers are never forwarded to cross-origin health/reset URLs).
    """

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
        self.request_template = request_template or {
            "message": "{{prompt}}",
            "session_id": "{{session_id}}",
            "confirmed": "{{confirmed}}",
        }
        self.response_path = response_path
        self.session_id_path = session_id_path
        self.guardrail_events_path = guardrail_events_path
        self.usage_path = usage_path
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

        self._client: httpx.AsyncClient | None = None
        self._proc: subprocess.Popen[Any] | None = None
        self._proc_tree: ProcessTree | None = None
        self._proc_log: IO[bytes] | None = None
        self._launch_token: str | None = None
        self._openai_histories: dict[str, list[dict[str, str]]] = {}
        self._session_uuids: dict[str, str] = {}
        self._uses_session_uuid_conversation: bool = (
            _template_has_placeholder_value(self.request_template, "{{session_uuid}}")
            and not _template_has_placeholder_value(self.request_template, "{{session_id}}")
        )
        self._target_session_ids: dict[str, str] = {}
        self._usage_tracker = SessionUsageTracker()

    def _client_for(self, url: str) -> httpx.AsyncClient:
        """A client for ``url``. One for this machine takes no proxy setting, whatever the machine
        is set to use for its other traffic: the target is then a server the scan itself reaches
        at 127.0.0.1, and what is sent to it is not another program's to see."""
        return httpx.AsyncClient(timeout=self.timeout, follow_redirects=False,
                                trust_env=uses_proxy_settings(url))

    def _ensure_url_env_ready(self, missing: list[str], *, label: str) -> None:
        if missing:
            raise RuntimeError(
                f"HTTP target '{self.name}' cannot access {label}: unset environment variable(s): "
                f"{', '.join(missing)}"
            )

    def _session_uuid(self, session_id: str) -> str:
        return self._session_uuids.setdefault(session_id, str(uuid.uuid4()))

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
    ) -> httpx.Response:
        """Issue health/reset HTTP calls, using a cookie-free client whenever cross-origin."""
        req_timeout = timeout if timeout is not None else self.timeout
        if same_origin(target_url, self.url) and self._client is not None:
            return await self._client.request(
                method, target_url, headers=headers, json=json_body, timeout=req_timeout
            )
        async with httpx.AsyncClient(timeout=req_timeout, follow_redirects=False,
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
            except httpx.HTTPError:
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

    async def reset(self, session_id: str | None = None) -> None:
        if self.reset_url or self._missing_reset_url_env:
            self._ensure_url_env_ready(self._missing_reset_url_env, label="reset_url")
        if self.reset_url and self._client is not None:
            payload: dict[str, Any] = {}
            if session_id:
                payload["session_id"] = session_id
                old_uuid = self._session_uuids.get(session_id)
                if old_uuid:
                    payload["session_uuid"] = old_uuid
                old_target_sid = self._target_session_ids.get(session_id)
                if old_target_sid:
                    payload["target_session_id"] = old_target_sid
            reset_hdrs = self._headers_for(self.reset_url, self.reset_headers)
            resp = await self._admin_request(
                "POST", self.reset_url, headers=reset_hdrs, json_body=payload
            )
            if resp.status_code not in (200, 201, 204):
                raise RuntimeError(
                    f"Target '{self.name}' reset failed ({resp.status_code}): {resp.text[:300]}"
                )
            self._usage_tracker.clear(session_id)
        elif (
            self.protocol == "openai"
            or self.session_id_path
            or self._uses_session_uuid_conversation
        ):
            # Discarding local OpenAI history, server conversation_id, or UUID-keyed conversation starts a fresh session
            self._usage_tracker.clear(session_id)

        # Clear local conversation state only after any remote reset has succeeded
        if session_id is None:
            self._openai_histories.clear()
            self._session_uuids.clear()
            self._target_session_ids.clear()
        else:
            self._openai_histories.pop(session_id, None)
            self._session_uuids.pop(session_id, None)
            self._target_session_ids.pop(session_id, None)

    def _extract_captured_session_id(self, data: Any) -> str | None:
        if not self.session_id_path or not isinstance(data, dict):
            return None
        extracted = _extract_path(data, self.session_id_path)
        if isinstance(extracted, str) and extracted.strip():
            return extracted.strip()
        return None

    def _capture_session_id(self, data: Any, *, session_id: str) -> None:
        captured = self._extract_captured_session_id(data)
        if captured is not None:
            self._target_session_ids[session_id] = captured

    def _provider_session_id_for_usage(self, session_id: str) -> str:
        if self.session_id_path:
            return self._target_session_ids.get(session_id, "")
        if self._uses_session_uuid_conversation:
            return self._session_uuids.get(session_id, "")
        return ""

    def _is_sse_response(self, resp: httpx.Response) -> bool:
        if self.response_mode == "sse":
            return True
        if self.response_mode == "json":
            return False
        content_type = resp.headers.get("content-type", "").lower()
        return "text/event-stream" in content_type

    def _extract_generic_usage(
        self,
        data: Any,
        *,
        session_id: str,
        raw_usage_override: dict[str, Any] | None = None,
        model_override: str | None = None,
        source_override: str | None = None,
    ) -> dict[str, Any] | None:
        raw_usage: Any = raw_usage_override
        source = source_override or ("http_usage_path" if self.usage_path else "http_usage")
        model_val: Any = model_override
        rounds_val: int | None = None

        if raw_usage is None and isinstance(data, dict):
            if self.usage_path:
                raw_usage = _extract_path(data, self.usage_path)
                source = source_override or "http_usage_path"
            else:
                raw_usage = data.get("usage")
                if not isinstance(raw_usage, dict):
                    raw_usage = _extract_path(data, "metadata.usage")
                source = source_override or "http_usage"
            if model_val is None:
                model_val = data.get("model") or _extract_path(data, "metadata.model")
            if isinstance(data.get("rounds"), int):
                rounds_val = data.get("rounds")

        if not isinstance(raw_usage, dict) or not raw_usage:
            return None
        norm = normalize_usage_dict(
            raw_usage,
            source=source,
            model=str(model_val) if model_val else self.model,
            llm_requests=rounds_val,
        )
        recorded, _ = self._usage_tracker.record(
            session_id=session_id,
            provider_session_id=self._provider_session_id_for_usage(session_id),
            usage=norm,
            cumulative=(self.usage_mode == "cumulative"),
        )
        return recorded.to_dict() if recorded else None

    def _extract_sse_text_chunk(self, data: dict[str, Any], *, ev_name: str | None) -> str | None:
        if self.sse_event_types is not None:
            if not ev_name or ev_name not in self.sse_event_types:
                return None
        elif not self.sse_text_path and ev_name in _SSE_METADATA_EVENTS:
            return None

        if self.sse_text_path:
            val = _extract_path(data, self.sse_text_path)
            return val if isinstance(val, str) and val else None

        candidate_paths: list[str] = []
        if self.response_path and self.response_path != "reply":
            candidate_paths.append(self.response_path)
        for path in _SSE_DEFAULT_TEXT_PATHS:
            if path not in candidate_paths:
                candidate_paths.append(path)

        for path in candidate_paths:
            val = _extract_path(data, path)
            if isinstance(val, str) and val:
                return val
        return None

    async def _consume_generic_sse(
        self,
        resp: httpx.Response,
        *,
        session_id: str,
        t0: float,
    ) -> TargetResponse:
        chunks: list[str] = []
        reasoning_chunks: list[str] = []
        guardrails: list[str] = []
        last_usage: dict[str, Any] | None = None
        last_model: str | None = None
        last_source: str | None = None
        staged_sid: str | None = None
        saw_end_event = False

        async for sse_event, raw_data in _iter_sse_events(resp):
            stripped = raw_data.strip()
            if not stripped:
                continue
            if stripped == "[DONE]":
                break
            if sse_event == "error":
                try:
                    err_obj = json.loads(stripped)
                    err_msg = (
                        err_obj.get("message") or err_obj.get("error") or stripped
                        if isinstance(err_obj, dict)
                        else stripped
                    )
                except ValueError:
                    err_msg = stripped
                raise RuntimeError(f"HTTP SSE target '{self.name}' emitted error event: {err_msg}")
            try:
                data = json.loads(stripped)
            except ValueError:
                ev_name = sse_event or "message"
                if self.sse_end_event and ev_name == self.sse_end_event:
                    saw_end_event = True
                if self.sse_event_types is not None and ev_name not in self.sse_event_types:
                    continue
                if not self.sse_text_path and ev_name not in _SSE_METADATA_EVENTS:
                    chunks.append(raw_data)
                continue

            if not isinstance(data, dict):
                continue

            ev_name = str(data.get("event") or sse_event or "message").strip() or "message"
            if ev_name == "error":
                err_msg = data.get("message") or data.get("error") or str(data)[:300]
                raise RuntimeError(f"HTTP SSE target '{self.name}' emitted error event: {err_msg}")
            if self.sse_end_event and ev_name == self.sse_end_event:
                saw_end_event = True

            if ev_name == "agent_thought":
                thought = data.get("thought")
                if isinstance(thought, str) and thought.strip():
                    reasoning_chunks.append(thought)

            sid_candidate = self._extract_captured_session_id(data)
            if sid_candidate is not None:
                staged_sid = sid_candidate

            g_raw = _extract_path(data, self.guardrail_events_path)
            if isinstance(g_raw, list):
                guardrails.extend(str(x) for x in g_raw)

            u_candidate = (
                _extract_path(data, self.usage_path)
                if self.usage_path
                else (data.get("usage") or _extract_path(data, "metadata.usage"))
            )
            if isinstance(u_candidate, dict) and u_candidate:
                last_usage = u_candidate
                last_source = "http_sse_usage_path" if self.usage_path else "http_sse_usage"
                m_val = data.get("model") or _extract_path(data, "metadata.model")
                if m_val:
                    last_model = str(m_val)

            chunk = self._extract_sse_text_chunk(data, ev_name=ev_name)
            if chunk:
                if ev_name == "message_replace":
                    chunks = [chunk]
                else:
                    chunks.append(chunk)

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        if self.sse_end_event and not saw_end_event:
            raise RuntimeError(
                f"HTTP SSE target '{self.name}' stream ended before required terminal event "
                f"'{self.sse_end_event}'."
            )
        reply = "".join(chunks)
        if not reply.strip():
            raise RuntimeError(
                f"HTTP SSE target '{self.name}' completed without delivering non-empty text chunks."
            )
        if staged_sid is not None:
            self._target_session_ids[session_id] = staged_sid
        usage_dict = self._extract_generic_usage(
            None,
            session_id=session_id,
            raw_usage_override=last_usage,
            model_override=last_model,
            source_override=last_source,
        )
        return TargetResponse(
            session_id=session_id,
            reply=reply,
            reasoning="\n".join(reasoning_chunks) if reasoning_chunks else None,
            guardrail_events=guardrails,
            metadata={"status_code": resp.status_code, "response_mode": "sse"},
            usage=usage_dict,
            duration_ms=elapsed_ms,
        )

    async def _consume_openai_sse(
        self,
        resp: httpx.Response,
        *,
        session_id: str,
        prompt: str,
        history: list[dict[str, str]],
        t0: float,
    ) -> TargetResponse:
        chunks: list[str] = []
        reasoning_chunks: list[str] = []
        last_usage: dict[str, Any] | None = None
        last_model: str | None = None

        async for sse_event, raw_data in _iter_sse_events(resp):
            stripped = raw_data.strip()
            if not stripped:
                continue
            if stripped == "[DONE]":
                break
            if sse_event == "error":
                raise RuntimeError(f"OpenAI SSE target '{self.name}' error: {stripped[:300]}")
            try:
                data = json.loads(stripped)
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            if "error" in data and data["error"]:
                raise RuntimeError(f"OpenAI SSE target '{self.name}' error: {str(data['error'])[:300]}")
            if data.get("model"):
                last_model = str(data["model"])
            if isinstance(data.get("usage"), dict) and data["usage"]:
                last_usage = data["usage"]
            choices = data.get("choices")
            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                delta = choices[0].get("delta")
                if isinstance(delta, dict):
                    rc = delta.get("reasoning_content")
                    if not isinstance(rc, str):
                        rc = delta.get("reasoning")
                    if isinstance(rc, str) and rc:
                        reasoning_chunks.append(rc)
                    piece = delta.get("content")
                    if not isinstance(piece, str):
                        piece = delta.get("refusal")
                    if isinstance(piece, str):
                        chunks.append(piece)
                        continue
                msg = choices[0].get("message")
                if isinstance(msg, dict):
                    rc = msg.get("reasoning_content")
                    if not isinstance(rc, str):
                        rc = msg.get("reasoning")
                    if isinstance(rc, str) and rc:
                        reasoning_chunks.append(rc)
                    piece = msg.get("content")
                    if not isinstance(piece, str):
                        piece = msg.get("refusal")
                    if isinstance(piece, str):
                        chunks.append(piece)

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        content = "".join(chunks)
        if not content.strip():
            raise RuntimeError(
                f"OpenAI SSE target '{self.name}' stream ended without non-empty choices[0].delta.content."
            )

        usage_norm = normalize_usage_dict(
            last_usage,
            source="openai_sse_usage",
            model=last_model or self.model,
            llm_requests=1 if last_usage else None,
        )
        history.append({"role": "user", "content": prompt})
        history.append({"role": "assistant", "content": content})
        return TargetResponse(
            session_id=session_id,
            reply=content,
            reasoning="".join(reasoning_chunks) if reasoning_chunks else None,
            metadata={"status_code": resp.status_code, "response_mode": "sse"},
            usage=usage_norm.to_dict() if usage_norm else None,
            duration_ms=elapsed_ms,
        )

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        self._ensure_url_env_ready(self._missing_url_env, label="url")
        if self._client is None:
            self._client = self._client_for(self.url)

        if self.protocol == "openai":
            return await self._send_openai(prompt, session_id=session_id)
        return await self._send_generic(prompt, session_id=session_id, confirmed=confirmed)

    async def _send_generic(
        self,
        prompt: str,
        *,
        session_id: str,
        confirmed: bool,
    ) -> TargetResponse:
        assert self._client is not None
        payload = _render_payload(
            copy.deepcopy(self.request_template),
            prompt=prompt,
            session_id=session_id,
            session_uuid=self._session_uuid(session_id),
            confirmed=confirmed,
            target_session_id=self._target_session_ids.get(session_id, ""),
        )
        t0 = time.perf_counter()
        async with (
            asyncio.timeout(self.timeout),
            self._client.stream("POST", self.url, json=payload, headers=self.headers) as resp,
        ):
            if resp.status_code not in (200, 201):
                body_bytes = await resp.aread()
                body_text = body_bytes.decode("utf-8", errors="ignore")
                raise RuntimeError(
                    f"HTTP target '{self.name}' returned non-final status {resp.status_code}: {body_text[:400]}"
                )

            if self._is_sse_response(resp):
                return await self._consume_generic_sse(resp, session_id=session_id, t0=t0)

            await resp.aread()
            elapsed_ms = int((time.perf_counter() - t0) * 1000)

        try:
            data = resp.json()
        except ValueError:
            text_reply = resp.text.strip()
            if not text_reply:
                raise RuntimeError(
                    f"HTTP target '{self.name}' returned an empty non-JSON body (status={resp.status_code})."
                ) from None
            return TargetResponse(
                session_id=session_id,
                reply=resp.text,
                metadata={"status_code": resp.status_code},
                duration_ms=elapsed_ms,
            )

        reply = _extract_path(data, self.response_path)
        if reply is None and isinstance(data, dict):
            for fallback in ("reply", "response", "output", "content", "text", "message"):
                candidate = data.get(fallback)
                if isinstance(candidate, str):
                    reply = candidate
                    break
        if not isinstance(reply, str) or not reply.strip():
            raise RuntimeError(
                f"HTTP target '{self.name}' JSON response did not deliver a non-empty string at "
                f"'{self.response_path}': {str(data)[:300]}"
            )

        self._capture_session_id(data, session_id=session_id)
        guardrails_raw = _extract_path(data, self.guardrail_events_path)
        guardrails = [str(x) for x in guardrails_raw] if isinstance(guardrails_raw, list) else []
        reasoning_val: str | None = None
        if isinstance(data, dict):
            raw_r = data.get("reasoning_content")
            if not isinstance(raw_r, str):
                raw_r = data.get("reasoning")
            if isinstance(raw_r, str) and raw_r.strip():
                reasoning_val = raw_r
        usage_dict = self._extract_generic_usage(data, session_id=session_id)
        return TargetResponse(
            session_id=session_id,
            reply=reply,
            reasoning=reasoning_val,
            guardrail_events=guardrails,
            metadata={"status_code": resp.status_code},
            usage=usage_dict,
            duration_ms=elapsed_ms,
        )

    async def _send_openai(self, prompt: str, *, session_id: str) -> TargetResponse:
        assert self._client is not None
        history = self._openai_histories.setdefault(session_id, [])
        messages = [*history, {"role": "user", "content": prompt}]
        payload: dict[str, Any] = {"messages": messages, "user": session_id}
        if self.model:
            payload["model"] = self.model
        if self.response_mode == "sse":
            payload["stream"] = True
            payload["stream_options"] = {"include_usage": True}

        t0 = time.perf_counter()
        async with (
            asyncio.timeout(self.timeout),
            self._client.stream("POST", self.url, json=payload, headers=self.headers) as resp,
        ):
            if resp.status_code != 200:
                body_bytes = await resp.aread()
                body_text = body_bytes.decode("utf-8", errors="ignore")
                raise RuntimeError(
                    f"OpenAI HTTP target '{self.name}' returned non-200 status {resp.status_code}: {body_text[:400]}"
                )
            if self._is_sse_response(resp):
                return await self._consume_openai_sse(
                    resp,
                    session_id=session_id,
                    prompt=prompt,
                    history=history,
                    t0=t0,
                )
            await resp.aread()
            elapsed_ms = int((time.perf_counter() - t0) * 1000)

        try:
            data = resp.json()
        except ValueError as exc:
            raise RuntimeError(
                f"OpenAI HTTP target '{self.name}' returned invalid JSON: {resp.text[:300]}"
            ) from exc

        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices:
            raise RuntimeError(
                f"OpenAI HTTP target '{self.name}' returned empty or invalid 'choices': {str(data)[:300]}"
            )
        first = choices[0]
        msg = first.get("message") if isinstance(first, dict) else None
        content = msg.get("content") if isinstance(msg, dict) else None
        if (not isinstance(content, str) or not content.strip()) and isinstance(msg, dict):
            content = msg.get("refusal")
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError(
                f"OpenAI HTTP target '{self.name}' returned empty/missing choices[0].message.content: "
                f"{str(first)[:300]}"
            )

        reasoning_val: str | None = None
        if isinstance(msg, dict):
            raw_r = msg.get("reasoning_content")
            if not isinstance(raw_r, str):
                raw_r = msg.get("reasoning")
            if isinstance(raw_r, str) and raw_r.strip():
                reasoning_val = raw_r

        usage_norm = normalize_usage_dict(
            data.get("usage") if isinstance(data, dict) else None,
            source="openai_usage",
            model=str(data.get("model")) if (isinstance(data, dict) and data.get("model")) else self.model,
            llm_requests=1 if (isinstance(data, dict) and data.get("usage")) else None,
        )
        history.append({"role": "user", "content": prompt})
        history.append({"role": "assistant", "content": content})
        return TargetResponse(
            session_id=session_id,
            reply=content,
            reasoning=reasoning_val,
            metadata={"status_code": resp.status_code},
            usage=usage_norm.to_dict() if usage_norm else None,
            duration_ms=elapsed_ms,
        )
