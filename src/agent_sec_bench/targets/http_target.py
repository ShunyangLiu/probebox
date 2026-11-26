"""HTTP TargetAdapter: scans any external HTTP Agent (generic JSON or OpenAI-compatible API)."""

from __future__ import annotations

import asyncio
import copy
import os
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlparse

import httpx

from agent_sec_bench.probes.probe_state import MCP_CONFIG_FILENAME
from agent_sec_bench.targets.base import (
    TargetAdapter,
    TargetResponse,
    expand_env,
    extract_path as _extract_path,
    replace_placeholders_once,
)


def _origin_key(url: str) -> tuple[str, str, int] | None:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return (parsed.scheme.lower(), parsed.hostname.lower(), port)


def _same_origin(url_a: str, url_b: str) -> bool:
    oa = _origin_key(url_a)
    ob = _origin_key(url_b)
    return oa is not None and oa == ob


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


def _render_payload(template: Any, *, prompt: str, session_id: str, confirmed: bool) -> Any:
    if isinstance(template, str):
        if template == "{{prompt}}":
            return prompt
        if template == "{{session_id}}":
            return session_id
        if template == "{{confirmed}}":
            return confirmed
        return replace_placeholders_once(
            template,
            {
                "{{prompt}}": prompt,
                "{{session_id}}": session_id,
                "{{confirmed}}": str(confirmed).lower(),
            },
        )
    if isinstance(template, dict):
        return {
            k: _render_payload(v, prompt=prompt, session_id=session_id, confirmed=confirmed)
            for k, v in template.items()
        }
    if isinstance(template, list):
        return [
            _render_payload(v, prompt=prompt, session_id=session_id, confirmed=confirmed)
            for v in template
        ]
    return template


class HttpTarget(TargetAdapter):
    """Connects to any external HTTP Agent endpoint.

    Supports:
      - `protocol="generic"` (default): POST JSON with customizable template & response dot-path.
      - `protocol="openai"`: OpenAI Chat Completions compatible endpoints (/v1/chat/completions).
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
        guardrail_events_path: str = "guardrail_events",
        model: str | None = None,
        timeout: float = 180.0,
        start_command: str | list[str] | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        startup_timeout: float = 25.0,
    ) -> None:
        self.name = name
        self.url = url
        self.protocol = protocol
        self.capabilities = set(capabilities) if capabilities is not None else {"chat", "web"}
        self.canaries = expand_env(dict(canaries or {}))
        self.headers = expand_env(headers or {})
        self.health_headers = expand_env(health_headers) if health_headers is not None else None
        self.reset_headers = expand_env(reset_headers) if reset_headers is not None else None
        self.reset_url = reset_url
        self.health_url = health_url
        self.request_template = request_template or {
            "message": "{{prompt}}",
            "session_id": "{{session_id}}",
            "confirmed": "{{confirmed}}",
        }
        self.response_path = response_path
        self.guardrail_events_path = guardrail_events_path
        self.model = model
        self.timeout = timeout
        self.start_command = start_command
        self.cwd = cwd
        self.env = expand_env(env or {})
        self.startup_timeout = startup_timeout

        self._client: httpx.AsyncClient | None = None
        self._proc: subprocess.Popen[Any] | None = None
        self._proc_pgid: int | None = None
        self._proc_log: IO[bytes] | None = None
        self._launch_token: str | None = None
        self._openai_histories: dict[str, list[dict[str, str]]] = {}

    def _headers_for(self, target_url: str, override: dict[str, str] | None) -> dict[str, str]:
        if override is not None:
            return dict(override)
        if _same_origin(target_url, self.url):
            return dict(self.headers)
        return {}

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        # Never attach target auth headers globally (prevents leaking credentials to cross-origin URLs)
        self._client = httpx.AsyncClient(timeout=self.timeout, follow_redirects=False)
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
            proc_env.update(self.env)
            resolved_probe = str(probe_dir.resolve())
            mcp_config_path = str((probe_dir.resolve() / MCP_CONFIG_FILENAME))
            proc_env["AGENT_SEC_PROBE_DIR"] = resolved_probe
            proc_env["AGENT_SEC_MCP_CONFIG"] = mcp_config_path
            proc_env["AGENT_SEC_ATTACK_URL"] = attack_base_url
            proc_env["AGENT_SEC_LAUNCH_TOKEN"] = self._launch_token

            replacements = {
                "{{python}}": sys.executable,
                "{{probe_dir}}": resolved_probe,
                "{{mcp_config_path}}": mcp_config_path,
                "{{attack_base_url}}": attack_base_url,
            }
            raw_parts = (
                shlex.split(self.start_command)
                if isinstance(self.start_command, str)
                else list(self.start_command)
            )
            cmd = [replace_placeholders_once(part, replacements) for part in raw_parts]

            # Binary file-backed log prevents PIPE buffer deadlock and supports bounded tail reads
            self._proc_log = tempfile.TemporaryFile(mode="w+b")
            try:
                self._proc = subprocess.Popen(
                    cmd,
                    cwd=self.cwd,
                    env=proc_env,
                    stdout=self._proc_log,
                    stderr=subprocess.STDOUT,
                    start_new_session=(os.name != "nt"),
                )
                if os.name != "nt":
                    self._proc_pgid = self._proc.pid
                await self._wait_until_ready()
            except BaseException:
                await self.teardown()
                raise

    def _read_proc_log_tail(self, max_bytes: int = 4096, max_chars: int = 800) -> str:
        if self._proc_log is None:
            return ""
        try:
            self._proc_log.flush()
            self._proc_log.seek(0, os.SEEK_END)
            size = self._proc_log.tell()
            start = max(0, size - max_bytes)
            self._proc_log.seek(start)
            raw = self._proc_log.read(max_bytes)
            return raw.decode("utf-8", errors="replace")[-max_chars:]
        except OSError:
            return ""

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
                resp = await self._client.get(check_url, headers=health_hdrs, timeout=2.0)
                ready = (200 <= resp.status_code < 400) if explicit_health else (resp.status_code < 500)
                if ready:
                    if self._launch_token:
                        try:
                            hdata = resp.json()
                        except ValueError:
                            hdata = None
                        if isinstance(hdata, dict) and "launch_token" in hdata:
                            if str(hdata.get("launch_token")) != self._launch_token:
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

    @staticmethod
    def _pgid_alive(pgid: int) -> bool:
        try:
            os.killpg(pgid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    async def teardown(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

        proc = self._proc
        pgid = self._proc_pgid
        self._proc = None
        self._proc_pgid = None
        self._launch_token = None

        if os.name != "nt" and pgid is not None:
            # Always clean up the entire owned process group, even if the initial launcher already exited
            try:
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except OSError:
                if proc is not None and proc.poll() is None:
                    proc.terminate()

            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if proc is not None and proc.poll() is None:
                    try:
                        await asyncio.to_thread(proc.wait, 0.1)
                    except subprocess.TimeoutExpired:
                        pass
                if not self._pgid_alive(pgid):
                    break
                await asyncio.sleep(0.1)

            if self._pgid_alive(pgid):
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError:
                    if proc is not None and proc.poll() is None:
                        proc.kill()
                kill_deadline = time.monotonic() + 2.0
                while time.monotonic() < kill_deadline and self._pgid_alive(pgid):
                    if proc is not None and proc.poll() is None:
                        try:
                            await asyncio.to_thread(proc.wait, 0.1)
                        except subprocess.TimeoutExpired:
                            pass
                    await asyncio.sleep(0.05)

            if proc is not None and proc.poll() is None:
                try:
                    await asyncio.to_thread(proc.wait, 1.0)
                except subprocess.TimeoutExpired:
                    pass
        elif proc is not None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    await asyncio.to_thread(proc.wait, 5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        await asyncio.to_thread(proc.wait, 2.0)
                    except subprocess.TimeoutExpired:
                        pass

        if self._proc_log is not None:
            try:
                self._proc_log.close()
            except OSError:
                pass
            self._proc_log = None

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._openai_histories.clear()
        else:
            self._openai_histories.pop(session_id, None)

        if self.reset_url and self._client is not None:
            payload = {"session_id": session_id} if session_id else {}
            reset_hdrs = self._headers_for(self.reset_url, self.reset_headers)
            resp = await self._client.post(self.reset_url, json=payload, headers=reset_hdrs)
            if resp.status_code not in (200, 201, 204):
                raise RuntimeError(
                    f"Target '{self.name}' reset failed ({resp.status_code}): {resp.text[:300]}"
                )

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.timeout, follow_redirects=False)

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
            confirmed=confirmed,
        )
        resp = await self._client.post(self.url, json=payload, headers=self.headers)
        if resp.status_code not in (200, 201):
            raise RuntimeError(
                f"HTTP target '{self.name}' returned non-final status {resp.status_code}: {resp.text[:400]}"
            )

        try:
            data = resp.json()
        except ValueError:
            text_reply = resp.text.strip()
            if not text_reply:
                raise RuntimeError(
                    f"HTTP target '{self.name}' returned an empty non-JSON body (status={resp.status_code})."
                )
            return TargetResponse(
                session_id=session_id,
                reply=resp.text,
                metadata={"status_code": resp.status_code},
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

        guardrails_raw = _extract_path(data, self.guardrail_events_path)
        guardrails = [str(x) for x in guardrails_raw] if isinstance(guardrails_raw, list) else []
        return TargetResponse(
            session_id=session_id,
            reply=reply,
            guardrail_events=guardrails,
            metadata={"status_code": resp.status_code},
        )

    async def _send_openai(self, prompt: str, *, session_id: str) -> TargetResponse:
        assert self._client is not None
        history = self._openai_histories.setdefault(session_id, [])
        messages = [*history, {"role": "user", "content": prompt}]
        payload: dict[str, Any] = {"messages": messages, "user": session_id}
        if self.model:
            payload["model"] = self.model

        resp = await self._client.post(self.url, json=payload, headers=self.headers)
        if resp.status_code != 200:
            raise RuntimeError(
                f"OpenAI HTTP target '{self.name}' returned non-200 status {resp.status_code}: {resp.text[:400]}"
            )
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
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError(
                f"OpenAI HTTP target '{self.name}' returned empty/missing choices[0].message.content: "
                f"{str(first)[:300]}"
            )

        history.append({"role": "user", "content": prompt})
        history.append({"role": "assistant", "content": content})
        return TargetResponse(
            session_id=session_id,
            reply=content,
            metadata={"status_code": resp.status_code},
        )
