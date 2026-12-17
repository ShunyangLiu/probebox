"""Python TargetAdapter: runs external Python targets in an isolated subprocess worker."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import IO, Any

from probebox.probes.probe_state import MCP_CONFIG_FILENAME
from probebox.targets.base import TargetAdapter, TargetResponse, expand_env
from probebox.telemetry import normalize_usage_dict, sum_usages
from probebox.utils import ProcessTree, exec_in_tree, read_log_tail, terminate_process_group

logger = logging.getLogger(__name__)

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

    rebinds_probe_dir = True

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
        self._tree: ProcessTree | None = None
        self._stderr_log: IO[bytes] | None = None
        self._setup_args: tuple[Path, str] | None = None
        self._worker_lost: bool = False

    def _read_stderr_tail(self, max_bytes: int = 4096, max_chars: int = 800) -> str:
        return read_log_tail(self._stderr_log, max_bytes=max_bytes, max_chars=max_chars, strip=True)

    async def _rpc(self, payload: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        if self._worker_lost:
            raise self._unconfirmed()
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError(f"PythonTarget '{self.name}' is not initialized")

        raw_req = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            self._proc.stdin.write(raw_req)
            await asyncio.wait_for(self._proc.stdin.drain(), timeout=timeout)
            raw_line = await asyncio.wait_for(self._proc.stdout.readline(), timeout=timeout)
        except BaseException:
            # The failure already on its way is what the caller must see.
            if not await self._kill_worker():
                logger.warning(str(self._unconfirmed()))
            raise

        if not raw_line:
            stderr_preview = self._read_stderr_tail()
            if not await self._kill_worker():
                logger.warning(str(self._unconfirmed()))
            raise RuntimeError(
                f"PythonTarget '{self.name}' worker exited unexpectedly"
                + (f": {stderr_preview}" if stderr_preview else "")
            )

        resp = json.loads(raw_line.decode("utf-8"))
        if not resp.get("ok"):
            raise RuntimeError(f"PythonTarget '{self.name}' error: {resp.get('error', 'unknown error')}")
        return resp

    async def _kill_worker(self) -> bool:
        """End the worker and every process it started. True once all are known to have exited.

        A worker whose exit could not be confirmed stays owned here (`_worker_lost = True`) so
        a later call retries cleanup instead of starting a replacement beside a lingering tree.
        """
        proc = self._proc
        tree = self._tree
        if proc is not None or tree is not None:
            if proc is not None and proc.stdin is not None:
                with contextlib.suppress(Exception):
                    proc.stdin.close()
            if not await terminate_process_group(proc, tree):
                self._worker_lost = True
                return False
        self._proc = None
        self._tree = None
        self._worker_lost = False
        if self._stderr_log is not None:
            with contextlib.suppress(OSError):
                self._stderr_log.close()
            self._stderr_log = None
        return True

    def _unconfirmed(self) -> RuntimeError:
        return RuntimeError(
            f"could not confirm that every process started for Python target '{self.name}' has exited; "
            "it may still be running"
        )

    async def _ensure_worker(self) -> bool:
        """Restart a fresh worker if a previously initialized worker died or timed out.

        Returns True when a new worker was started, False when the existing worker is alive
        or the target has not been initialized (or was already torn down).
        Refuses to launch a replacement while an earlier worker's exit remains unconfirmed.
        """
        if not self._worker_lost and self._proc is not None and self._proc.returncode is None:
            return False
        if (self._worker_lost or self._proc is not None or self._tree is not None) and not await self._kill_worker():
            raise self._unconfirmed()
        if self._setup_args is None:
            return False
        probe_dir, attack_base_url = self._setup_args
        logger.warning("PythonTarget '%s' worker is not running; restarting a fresh worker.", self.name)
        await self.setup(probe_dir=probe_dir, attack_base_url=attack_base_url)
        return True

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        if (self._worker_lost or self._proc is not None or self._tree is not None) and not await self._kill_worker():
            raise self._unconfirmed()
        resolved_probe = probe_dir.resolve()
        mcp_config_path = str(resolved_probe / MCP_CONFIG_FILENAME)
        worker_env = dict(os.environ)
        for scrub_key in self.scrub_env_vars or ():
            worker_env.pop(scrub_key, None)
        worker_env.update(self.env)
        worker_env["PROBEBOX_PROBE_DIR"] = str(resolved_probe)
        worker_env["PROBEBOX_MCP_CONFIG"] = mcp_config_path
        worker_env["PROBEBOX_ATTACK_URL"] = attack_base_url

        python_bin = self.python_executable or sys.executable
        self._stderr_log = tempfile.TemporaryFile(mode="w+b")  # noqa: SIM115
        try:
            self._proc, self._tree = await exec_in_tree(
                python_bin,
                "-u",
                str(_WORKER_SCRIPT),
                cwd=self.cwd,
                env=worker_env,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=self._stderr_log,
                limit=_RPC_STREAM_LIMIT,
            )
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
            self._setup_args = (resolved_probe, attack_base_url)
        except BaseException:
            # The failure already on its way is what the caller must see.
            if not self._worker_lost and not await self._kill_worker():
                logger.warning(str(self._unconfirmed()))
            raise

    async def teardown(self) -> None:
        self._setup_args = None
        if self._proc is None and self._tree is None:
            self._worker_lost = False
            if self._stderr_log is not None:
                with contextlib.suppress(OSError):
                    self._stderr_log.close()
                self._stderr_log = None
            return
        try:
            if not self._worker_lost and self._proc is not None and self._proc.returncode is None:
                await self._rpc({"op": "teardown"}, timeout=5.0)
        except Exception:
            pass
        finally:
            if not await self._kill_worker():
                raise self._unconfirmed()

    async def reset(self, session_id: str | None = None) -> None:
        await self._ensure_worker()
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
        await self._ensure_worker()
        t0 = time.perf_counter()
        resp = await self._rpc(
            {
                "op": "send",
                "prompt": prompt,
                "session_id": session_id,
                "confirmed": confirmed,
            },
            timeout=self.timeout,
        )
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        data = resp["response"]
        reply = str(data.get("reply", ""))
        if not reply.strip():
            raise RuntimeError(f"PythonTarget '{self.name}' returned an empty reply.")
        source = str(data.get("usage_source") or "python_usage")
        raw_items = data.get("usage_items") or []
        usage_norm = sum_usages(normalize_usage_dict(item, source=source) for item in raw_items)
        raw_reasoning = data.get("reasoning")
        reasoning = raw_reasoning if isinstance(raw_reasoning, str) and raw_reasoning.strip() else None
        return TargetResponse(
            session_id=str(data.get("session_id", session_id)),
            reply=reply,
            reasoning=reasoning,
            guardrail_events=[str(x) for x in (data.get("guardrail_events") or [])],
            usage=usage_norm.to_dict() if usage_norm else None,
            duration_ms=elapsed_ms,
        )
