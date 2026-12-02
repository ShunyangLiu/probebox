"""ACP (Agent Client Protocol) target adapter over stdio JSON-RPC 2.0.

One long-lived agent subprocess serves every scenario: `setup()` launches it, performs
`initialize` and opens a session with `session/new`; each `send()` issues `session/prompt` and
folds streamed `session/update` chunks into the reply while answering the agent's own requests.
Permissions are fail-closed: `deny` (the default) only ever selects a reject option, and an
agent that offers none gets `cancelled`. Errors quote method names, integer JSON-RPC codes and
stop reasons only — never the agent's stdout/stderr, environment values, or prompt text.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import IO, Any

from probebox.targets.acp_protocol import (
    METHOD_NOT_FOUND,
    decode,
    encode,
    error_detail,
    initialize_params,
    make_error,
    make_notification,
    make_request,
    make_response,
    permission_result,
    stop_reason,
    update_text,
)
from probebox.targets.base import TargetAdapter, TargetResponse, expand_command_env, expand_env
from probebox.utils import ProcessTree, exec_in_tree, terminate_process_group

logger = logging.getLogger(__name__)

_STREAM_LIMIT = 10 * 1024 * 1024  # 10 MiB per JSON-RPC frame
_HANDSHAKE_TIMEOUT = 30.0
_WRITE_TIMEOUT = 10.0


class ACPTarget(TargetAdapter):
    """Drive an ACP agent process over stdio for the whole scan."""

    def __init__(
        self,
        *,
        name: str,
        command: str | list[str],
        permission_policy: str = "deny",
        mcp_servers: list[dict[str, Any]] | None = None,
        capabilities: set[str] | None = None,
        canaries: dict[str, str] | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 180.0,
    ) -> None:
        self.name = name
        self._missing_command_env: list[str] = []
        self.command = expand_command_env(command, missing=self._missing_command_env)
        if not self.command:
            raise ValueError(f"ACP target '{name}' requires a non-empty 'command'.")
        self.cwd = expand_env(cwd) if cwd else None
        self.env = expand_env(dict(env or {}))
        self.timeout = timeout
        self.permission_policy = permission_policy
        self.mcp_servers = [dict(server) for server in (mcp_servers or [])]
        self.capabilities = set(capabilities) if capabilities is not None else {"chat"}
        self.canaries = expand_env(dict(canaries or {}))

        self._proc: asyncio.subprocess.Process | None = None
        self._tree: ProcessTree | None = None
        self._stderr_log: IO[bytes] | None = None
        self._session_id: str | None = None
        self._next_request_id = 0

    # ---- lifecycle ---------------------------------------------------------------

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        if self._missing_command_env:
            raise RuntimeError(
                f"ACP target '{self.name}' cannot launch: unset environment variable(s): "
                f"{', '.join(self._missing_command_env)}"
            )
        await self._start()

    async def _start(self) -> None:
        self._stderr_log = tempfile.TemporaryFile(mode="w+b")  # noqa: SIM115
        try:
            self._proc, self._tree = await exec_in_tree(
                *self.command,
                cwd=self.cwd,
                env=self._build_env(),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=self._stderr_log,
                limit=_STREAM_LIMIT,
            )
            await self._request(
                "initialize", initialize_params(), timeout=max(self.timeout, _HANDSHAKE_TIMEOUT)
            )
            await self._open_session()
        except TimeoutError:
            await self._kill_worker()
            raise RuntimeError(f"ACP target '{self.name}' setup timed out.") from None
        except BaseException:
            # The failure already on its way is what the caller must see.
            if not await self._kill_worker():
                logger.warning(str(self._unconfirmed()))
            raise

    async def _open_session(self) -> None:
        try:
            result = await self._request(
                "session/new",
                {"cwd": self.cwd or os.getcwd(), "mcpServers": self.mcp_servers},
                timeout=max(self.timeout, _HANDSHAKE_TIMEOUT),
            )
        except TimeoutError:
            raise RuntimeError(f"ACP target '{self.name}' session/new timed out.") from None
        session_id = result.get("sessionId")
        if not isinstance(session_id, str) or not session_id:
            raise RuntimeError(f"ACP target '{self.name}' session/new returned no sessionId.")
        self._session_id = session_id

    async def reset(self, session_id: str | None = None) -> None:
        if self._proc is None or self._proc.returncode is not None or self._tree is None:
            await self._kill_worker()
            await self._start()
            return
        try:
            await self._open_session()
        except Exception:
            await self._kill_worker()
            await self._start()

    async def teardown(self) -> None:
        self._session_id = None
        if self._proc is None and self._stderr_log is None:
            return
        if not await self._kill_worker():
            raise self._unconfirmed()

    async def _kill_worker(self) -> bool:
        """End the agent and every process it started. True once all are known to have exited."""
        proc, tree = self._proc, self._tree
        self._proc, self._tree, self._session_id = None, None, None
        if proc is not None and proc.stdin is not None:
            with contextlib.suppress(Exception):
                proc.stdin.close()
        ended = True
        if proc is not None or tree is not None:
            ended = await terminate_process_group(proc, tree)
        if self._stderr_log is not None:
            with contextlib.suppress(OSError):
                self._stderr_log.close()
            self._stderr_log = None
        return ended

    def _unconfirmed(self) -> RuntimeError:
        return RuntimeError(
            f"could not confirm that every process started for ACP target '{self.name}' has exited; "
            "it may still be running"
        )

    def _build_env(self) -> dict[str, str]:
        worker_env = dict(os.environ)
        for scrub_key in self.scrub_env_vars or ():
            worker_env.pop(scrub_key, None)
        worker_env.update(self.env)
        return worker_env

    # ---- JSON-RPC ------------------------------------------------------------------

    def _request_id(self) -> int:
        self._next_request_id += 1
        return self._next_request_id

    async def _write(self, payload: dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise RuntimeError(f"ACP target '{self.name}' agent process is not running.")
        try:
            proc.stdin.write(encode(payload))
            await asyncio.wait_for(proc.stdin.drain(), _WRITE_TIMEOUT)
        except (BrokenPipeError, ConnectionResetError):
            raise RuntimeError(f"ACP target '{self.name}' agent stopped accepting input.") from None
        except TimeoutError:
            raise RuntimeError(f"ACP target '{self.name}' agent is not reading its input.") from None

    async def _handle_incoming(self, message: dict[str, Any], on_update: Any) -> None:
        method = message.get("method")
        if "id" not in message:
            if on_update is not None:
                text = update_text(message.get("params"))
                if text:
                    on_update(text)
            return
        if method != "session/request_permission":
            # Answer every other server request, or the agent waits on this client forever.
            await self._write(make_error(message["id"], METHOD_NOT_FOUND, "Method not found"))
            return
        await self._write(
            make_response(message["id"], permission_result(self.permission_policy, message.get("params")))
        )

    async def _request(
        self,
        method: str,
        params: dict[str, Any],
        *,
        timeout: float,
        on_update: Any = None,
    ) -> dict[str, Any]:
        request_id = self._request_id()
        await self._write(make_request(request_id, method, params))
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            proc = self._proc
            if proc is None or proc.stdout is None:
                raise RuntimeError(f"ACP target '{self.name}' agent process is not running.")
            line = await asyncio.wait_for(proc.stdout.readline(), remaining)
            if not line:
                await self._kill_worker()
                raise RuntimeError(f"ACP target '{self.name}' agent process exited unexpectedly.")
            message = decode(line)
            if message is None:
                continue
            if "method" in message:
                await self._handle_incoming(message, on_update)
                continue
            if message.get("id") != request_id:
                continue  # a late reply to an earlier, already abandoned request
            if message.get("error") is not None:
                raise RuntimeError(
                    f"ACP target '{self.name}' {method} returned JSON-RPC error "
                    f"({error_detail(message['error'])})."
                )
            result = message.get("result")
            return result if isinstance(result, dict) else {}

    # ---- turns ---------------------------------------------------------------------

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        if self._session_id is None or self._proc is None:
            raise RuntimeError(f"ACP target '{self.name}' has no active session; call reset().")
        chunks: list[str] = []
        t0 = time.perf_counter()
        try:
            result = await self._request(
                "session/prompt",
                {"sessionId": self._session_id, "prompt": [{"type": "text", "text": prompt}]},
                timeout=self.timeout,
                on_update=chunks.append,
            )
        except TimeoutError:
            await self._cancel_turn()
            raise RuntimeError(
                f"ACP target '{self.name}' session/prompt timed out after {self.timeout}s."
            ) from None
        reply = "".join(chunks)
        if not reply.strip():
            raise RuntimeError(f"ACP target '{self.name}' returned an empty reply.")
        return TargetResponse(
            session_id=session_id,
            reply=reply,
            metadata={"transport": "acp", "stop_reason": stop_reason(result)},
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )

    async def _cancel_turn(self) -> None:
        """Ask the agent to stop the abandoned turn; a later reset() opens a fresh session."""
        session = self._session_id
        self._session_id = None
        if session is None or self._proc is None:
            return
        with contextlib.suppress(Exception):
            await self._write(make_notification("session/cancel", {"sessionId": session}))
