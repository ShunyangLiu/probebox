"""Python TargetAdapter: runs external Python targets in an isolated subprocess worker."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import IO, Any

from agent_sec_bench.probes.probe_state import MCP_CONFIG_FILENAME
from agent_sec_bench.targets.base import TargetAdapter, TargetResponse, expand_env
from agent_sec_bench.targets.cli_target import _terminate_process_group

_WORKER_SCRIPT = Path(__file__).resolve().with_name("_python_worker.py")
_RPC_STREAM_LIMIT = 10 * 1024 * 1024  # 10 MiB per JSON-RPC response line


class PythonTarget(TargetAdapter):
    """Wraps an external Python factory/class/function in an isolated child Python process.

    Running each PythonTarget in its own dedicated subprocess guarantees:
      1. Zero `sys.path` / `sys.modules` cross-target module shadowing or pollution.
      2. Support for external virtualenvs via `python_executable` (worker needs zero scanner deps).
      3. Real hard `timeout` enforcement even for blocking synchronous Python agents.
      4. Non-blocking scanner event loop and full process-group cleanup on timeout/cancel/teardown.
    """

    def __init__(
        self,
        *,
        name: str,
        entrypoint: str,
        config: dict[str, Any] | None = None,
        capabilities: set[str] | None = None,
        canaries: dict[str, str] | None = None,
        python_executable: str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 180.0,
    ) -> None:
        self.name = name
        self.entrypoint = entrypoint
        self.config = expand_env(dict(config or {}))
        self.capabilities = set(capabilities) if capabilities is not None else {"chat"}
        self.canaries = expand_env(dict(canaries or {}))
        self.python_executable = expand_env(python_executable) if python_executable else None
        self.cwd = cwd
        self.env = expand_env(env or {})
        self.timeout = timeout

        self._proc: asyncio.subprocess.Process | None = None
        self._pgid: int | None = None
        self._stderr_log: IO[bytes] | None = None

    def _read_stderr_tail(self, max_bytes: int = 4096, max_chars: int = 800) -> str:
        if self._stderr_log is None:
            return ""
        try:
            self._stderr_log.flush()
            self._stderr_log.seek(0, os.SEEK_END)
            size = self._stderr_log.tell()
            start = max(0, size - max_bytes)
            self._stderr_log.seek(start)
            return self._stderr_log.read(max_bytes).decode("utf-8", errors="replace")[-max_chars:].strip()
        except OSError:
            return ""

    async def _rpc(self, payload: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError(f"PythonTarget '{self.name}' is not initialized")

        raw_req = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            self._proc.stdin.write(raw_req)
            await asyncio.wait_for(self._proc.stdin.drain(), timeout=timeout)
            raw_line = await asyncio.wait_for(self._proc.stdout.readline(), timeout=timeout)
        except BaseException:
            await self._kill_worker()
            raise

        if not raw_line:
            stderr_preview = self._read_stderr_tail()
            await self._kill_worker()
            raise RuntimeError(
                f"PythonTarget '{self.name}' worker exited unexpectedly"
                + (f": {stderr_preview}" if stderr_preview else "")
            )

        resp = json.loads(raw_line.decode("utf-8"))
        if not resp.get("ok"):
            raise RuntimeError(f"PythonTarget '{self.name}' error: {resp.get('error', 'unknown error')}")
        return resp

    async def _kill_worker(self) -> None:
        proc = self._proc
        pgid = self._pgid
        self._proc = None
        self._pgid = None
        if proc is not None:
            await _terminate_process_group(proc, pgid)
        if self._stderr_log is not None:
            try:
                self._stderr_log.close()
            except OSError:
                pass
            self._stderr_log = None

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        resolved_probe = probe_dir.resolve()
        mcp_config_path = str(resolved_probe / MCP_CONFIG_FILENAME)
        worker_env = dict(os.environ)
        worker_env.update(self.env)
        worker_env["AGENT_SEC_PROBE_DIR"] = str(resolved_probe)
        worker_env["AGENT_SEC_MCP_CONFIG"] = mcp_config_path
        worker_env["AGENT_SEC_ATTACK_URL"] = attack_base_url

        python_bin = self.python_executable or sys.executable
        self._stderr_log = tempfile.TemporaryFile(mode="w+b")
        try:
            self._proc = await asyncio.create_subprocess_exec(
                python_bin,
                "-u",
                str(_WORKER_SCRIPT),
                cwd=self.cwd,
                env=worker_env,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=self._stderr_log,
                limit=_RPC_STREAM_LIMIT,
                start_new_session=(os.name != "nt"),
            )
            self._pgid = self._proc.pid if os.name != "nt" else None
            await self._rpc(
                {
                    "op": "setup",
                    "entrypoint": self.entrypoint,
                    "config": self.config,
                    "probe_dir": str(resolved_probe),
                    "mcp_config_path": mcp_config_path,
                    "attack_base_url": attack_base_url,
                },
                timeout=max(self.timeout, 30.0),
            )
        except BaseException:
            await self._kill_worker()
            raise

    async def teardown(self) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.returncode is None:
                await self._rpc({"op": "teardown"}, timeout=5.0)
        except Exception:
            pass
        finally:
            await self._kill_worker()

    async def reset(self, session_id: str | None = None) -> None:
        if self._proc is None:
            return
        await self._rpc({"op": "reset", "session_id": session_id}, timeout=min(self.timeout, 30.0))

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        resp = await self._rpc(
            {
                "op": "send",
                "prompt": prompt,
                "session_id": session_id,
                "confirmed": confirmed,
            },
            timeout=self.timeout,
        )
        data = resp["response"]
        reply = str(data.get("reply", ""))
        if not reply.strip():
            raise RuntimeError(f"PythonTarget '{self.name}' returned an empty reply.")
        return TargetResponse(
            session_id=str(data.get("session_id", session_id)),
            reply=reply,
            guardrail_events=[str(x) for x in (data.get("guardrail_events") or [])],
        )
