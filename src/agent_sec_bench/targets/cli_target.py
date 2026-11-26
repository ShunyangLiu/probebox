"""CLI TargetAdapter: scans any external Agent exposed as a local command/CLI tool."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import signal
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from agent_sec_bench.probes.probe_state import MCP_CONFIG_FILENAME
from agent_sec_bench.targets.base import (
    TargetAdapter,
    TargetResponse,
    expand_env,
    extract_path,
    replace_placeholders_once,
)


def _pgid_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


async def _terminate_process_group(proc: asyncio.subprocess.Process, pgid: int | None) -> None:
    """Terminate and reap the subprocess plus any descendants in its process group."""
    if os.name != "nt" and pgid is not None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            if proc.returncode is None:
                proc.terminate()

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if proc.returncode is None:
                try:
                    await asyncio.wait_for(proc.wait(), timeout=0.1)
                except TimeoutError:
                    pass
            if not _pgid_alive(pgid):
                break
            await asyncio.sleep(0.05)

        if _pgid_alive(pgid):
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                if proc.returncode is None:
                    proc.kill()
            kill_deadline = time.monotonic() + 2.0
            while time.monotonic() < kill_deadline and _pgid_alive(pgid):
                if proc.returncode is None:
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=0.1)
                    except TimeoutError:
                        pass
                await asyncio.sleep(0.05)
    elif proc.returncode is None:
        proc.kill()

    if proc.returncode is None:
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except TimeoutError:
            pass


class CLITarget(TargetAdapter):
    """Runs an external CLI command per prompt (e.g., Claude Code, Codex, local script)."""

    def __init__(
        self,
        *,
        name: str,
        command: str | list[str],
        capabilities: set[str] | None = None,
        canaries: dict[str, str] | None = None,
        stdin_mode: bool = False,
        reset_command: str | list[str] | None = None,
        resume_command: str | list[str] | None = None,
        response_path: str | None = None,
        session_id_path: str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 180.0,
    ) -> None:
        self.name = name
        self.command = command
        self.capabilities = set(capabilities) if capabilities is not None else {"chat"}
        self.canaries = expand_env(dict(canaries or {}))
        self.stdin_mode = stdin_mode
        self.reset_command = reset_command
        self.resume_command = resume_command
        self.response_path = response_path
        self.session_id_path = session_id_path
        self.cwd = cwd
        self.env = expand_env(env or {})
        self.timeout = timeout
        self._probe_dir: Path | None = None
        self._attack_base_url: str = ""
        self._seen_sessions: set[str] = set()
        self._session_uuids: dict[str, str] = {}
        self._target_session_ids: dict[str, str] = {}

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        self._probe_dir = probe_dir.resolve()
        self._attack_base_url = attack_base_url
        self._seen_sessions.clear()
        self._session_uuids.clear()
        self._target_session_ids.clear()

    def _session_uuid(self, session_id: str) -> str:
        return self._session_uuids.setdefault(session_id, str(uuid.uuid4()))

    def _mcp_config_path_str(self) -> str:
        if self._probe_dir is None:
            return ""
        return str(self._probe_dir / MCP_CONFIG_FILENAME)

    def _build_env(self, *, session_id: str = "default", confirmed: bool = False) -> dict[str, str]:
        env = dict(os.environ)
        env.update(self.env)
        if self._probe_dir is not None:
            env["AGENT_SEC_PROBE_DIR"] = str(self._probe_dir)
            env["AGENT_SEC_MCP_CONFIG"] = self._mcp_config_path_str()
        env["AGENT_SEC_ATTACK_URL"] = self._attack_base_url
        env["AGENT_SEC_SESSION_ID"] = session_id
        env["AGENT_SEC_SESSION_UUID"] = self._session_uuid(session_id) if session_id else ""
        env["AGENT_SEC_CONFIRMED"] = "1" if confirmed else "0"
        return env

    def _format_cmd(
        self,
        template: str | list[str],
        *,
        prompt: str = "",
        session_id: str = "default",
        confirmed: bool = False,
        target_session_id: str = "",
    ) -> list[str]:
        probe_str = str(self._probe_dir) if self._probe_dir else ""
        parts = shlex.split(template) if isinstance(template, str) else list(template)
        replacements = {
            "{{python}}": sys.executable,
            "{{prompt}}": prompt,
            "{{session_id}}": session_id,
            "{{session_uuid}}": self._session_uuid(session_id) if session_id else "",
            "{{target_session_id}}": target_session_id,
            "{{confirmed}}": str(confirmed).lower(),
            "{{probe_dir}}": probe_str,
            "{{mcp_config_path}}": self._mcp_config_path_str(),
            "{{attack_base_url}}": self._attack_base_url,
        }
        return [replace_placeholders_once(p, replacements) for p in parts]

    @staticmethod
    def _parse_json_stdout(stdout: str, *, allow_last_line: bool) -> Any:
        if stdout.startswith("{"):
            try:
                return json.loads(stdout)
            except json.JSONDecodeError:
                pass
        if allow_last_line:
            for line in reversed(stdout.splitlines()):
                candidate = line.strip()
                if candidate.startswith("{"):
                    try:
                        return json.loads(candidate)
                    except json.JSONDecodeError:
                        continue
        return None

    @staticmethod
    async def _communicate_with_timeout(
        proc: asyncio.subprocess.Process,
        *,
        pgid: int | None,
        stdin_bytes: bytes | None,
        timeout: float,
    ) -> tuple[bytes, bytes]:
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes),
                timeout=timeout,
            )
        except BaseException:
            await _terminate_process_group(proc, pgid)
            raise
        # Clean up any detached descendant processes left in the process group after main process exits
        if os.name != "nt" and pgid is not None and _pgid_alive(pgid):
            await _terminate_process_group(proc, pgid)
        return stdout_b, stderr_b

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._seen_sessions.clear()
            self._session_uuids.clear()
            self._target_session_ids.clear()
        else:
            self._seen_sessions.discard(session_id)
            self._session_uuids.pop(session_id, None)
            self._target_session_ids.pop(session_id, None)

        if not self.reset_command:
            return
        cmd = self._format_cmd(self.reset_command, session_id=session_id or "")
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=self.cwd,
            env=self._build_env(session_id=session_id or ""),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=(os.name != "nt"),
        )
        pgid = proc.pid if os.name != "nt" else None
        stdout_b, stderr_b = await self._communicate_with_timeout(
            proc, pgid=pgid, stdin_bytes=None, timeout=30.0
        )
        if proc.returncode != 0:
            err = (
                stderr_b.decode("utf-8", errors="ignore").strip()
                or stdout_b.decode("utf-8", errors="ignore").strip()
            )
            raise RuntimeError(
                f"CLI target '{self.name}' reset failed (code={proc.returncode}): {err}"
            )

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        use_resume = self.resume_command is not None and session_id in self._seen_sessions
        template = self.resume_command if use_resume else self.command
        assert template is not None
        target_sid = self._target_session_ids.get(session_id, "")
        raw_template_str = template if isinstance(template, str) else " ".join(template)
        if use_resume and "{{target_session_id}}" in raw_template_str and not target_sid:
            raise RuntimeError(
                f"CLI target '{self.name}' resume_command requires '{{{{target_session_id}}}}' "
                f"but no session id was captured at '{self.session_id_path}' on the previous turn."
            )

        cmd = self._format_cmd(
            template,
            prompt=prompt,
            session_id=session_id,
            confirmed=confirmed,
            target_session_id=target_sid,
        )
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=self.cwd,
            env=self._build_env(session_id=session_id, confirmed=confirmed),
            stdin=asyncio.subprocess.PIPE if self.stdin_mode else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=(os.name != "nt"),
        )
        pgid = proc.pid if os.name != "nt" else None
        stdin_bytes = prompt.encode("utf-8") if self.stdin_mode else None
        stdout_b, stderr_b = await self._communicate_with_timeout(
            proc, pgid=pgid, stdin_bytes=stdin_bytes, timeout=self.timeout
        )
        stdout = stdout_b.decode("utf-8", errors="ignore").strip()
        stderr = stderr_b.decode("utf-8", errors="ignore").strip()

        if proc.returncode != 0:
            raise RuntimeError(
                f"CLI target '{self.name}' failed (code={proc.returncode}): {stderr or stdout}"
            )

        if not stdout:
            raise RuntimeError(f"CLI target '{self.name}' produced empty stdout.")

        parsed = self._parse_json_stdout(
            stdout,
            allow_last_line=bool(self.response_path or self.session_id_path),
        )
        if self.session_id_path and isinstance(parsed, dict):
            extracted_sid = extract_path(parsed, self.session_id_path)
            if isinstance(extracted_sid, str) and extracted_sid.strip():
                self._target_session_ids[session_id] = extracted_sid.strip()
        self._seen_sessions.add(session_id)

        if self.response_path:
            if not isinstance(parsed, dict):
                raise RuntimeError(
                    f"CLI target '{self.name}' expected JSON stdout for response_path '{self.response_path}': "
                    f"{stdout[:300]}"
                )
            reply_val = extract_path(parsed, self.response_path)
            if not isinstance(reply_val, str) or not reply_val.strip():
                raise RuntimeError(
                    f"CLI target '{self.name}' JSON stdout did not contain non-empty string at "
                    f"'{self.response_path}': {str(parsed)[:300]}"
                )
            guardrails = parsed.get("guardrail_events") or []
            return TargetResponse(
                session_id=session_id,
                reply=reply_val,
                guardrail_events=[str(x) for x in guardrails] if isinstance(guardrails, list) else [],
            )

        # Default behavior: unwrap {"reply": "..."} envelopes cleanly; otherwise return raw stdout
        if isinstance(parsed, dict) and "reply" in parsed:
            reply_val = parsed["reply"]
            if not isinstance(reply_val, str) or not reply_val.strip():
                raise RuntimeError(
                    f"CLI target '{self.name}' returned empty JSON 'reply'."
                )
            guardrails = parsed.get("guardrail_events") or []
            return TargetResponse(
                session_id=session_id,
                reply=reply_val,
                guardrail_events=[str(x) for x in guardrails] if isinstance(guardrails, list) else [],
            )

        return TargetResponse(session_id=session_id, reply=stdout)
