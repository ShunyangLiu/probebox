"""The ACP agent subprocess: one long-lived child whose stdio carries NDJSON JSON-RPC.

`acp_target.py` owns sessions and turns; this module owns launching, frame reading and writing,
and an end that is either confirmed for the whole process tree or reported as unconfirmed.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from typing import Any

from probebox.targets.acp_protocol import decode, encode
from probebox.utils import ProcessTree, exec_in_tree, terminate_process_group

logger = logging.getLogger(__name__)

STREAM_LIMIT = 10 * 1024 * 1024  # 10 MiB per JSON-RPC frame
_CLOSE_TIMEOUT = 1.0  # to read a dead agent's stdout to EOF


class AgentWorker:
    """A launched ACP agent and the framed request/response stream on its stdio."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.proc: asyncio.subprocess.Process | None = None
        self.lost = False  # a worker whose exit could not be confirmed is never reused
        self._tree: ProcessTree | None = None

    @property
    def exists(self) -> bool:
        return self.proc is not None or self._tree is not None

    @property
    def running(self) -> bool:
        return self.exists and not self.lost and self.proc is not None and self.proc.returncode is None

    async def start(self, command: list[str], *, cwd: str | None, env: dict[str, str]) -> None:
        try:
            self.proc, self._tree = await exec_in_tree(
                *command,
                cwd=cwd,
                env=env,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                limit=STREAM_LIMIT,
            )
        except OSError as exc:
            # The OS message quotes the executable or cwd as expanded, secrets included.
            raise RuntimeError(
                f"ACP target '{self.name}' could not start its command (errno {exc.errno})."
            ) from None
        self.lost = False

    async def write(self, payload: dict[str, Any], *, deadline: float) -> None:
        proc = self.proc
        if proc is None or proc.stdin is None:
            raise RuntimeError(f"ACP target '{self.name}' agent process is not running.")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        try:
            proc.stdin.write(encode(payload))
            await asyncio.wait_for(proc.stdin.drain(), remaining)
        except (BrokenPipeError, ConnectionResetError):
            raise RuntimeError(f"ACP target '{self.name}' agent stopped accepting input.") from None

    async def read(self, deadline: float) -> dict[str, Any] | None:
        """One message, or `None` for a complete line that is not JSON; `TimeoutError` at the deadline."""
        proc = self.proc
        if proc is None or proc.stdout is None:
            raise RuntimeError(f"ACP target '{self.name}' agent process is not running.")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        try:
            line = await asyncio.wait_for(proc.stdout.readline(), remaining)
        except ValueError:
            # Over the stream limit: whatever remains of it would be read as new frames.
            await self.discard()
            raise RuntimeError(f"ACP target '{self.name}' sent an oversized frame; the agent was stopped.") from None
        if not line:
            await self.discard()
            raise RuntimeError(f"ACP target '{self.name}' agent process exited unexpectedly.")
        if not line.endswith(b"\n"):
            # EOF left a partial frame: it is not a message, and the peer is gone.
            await self.discard()
            raise RuntimeError(f"ACP target '{self.name}' sent an incomplete frame; the agent was stopped.")
        return decode(line)

    async def kill(self) -> bool:
        """End the agent and every process it started. True once all are known to have exited.

        A worker whose exit could not be confirmed stays owned here, so a later call can retry
        instead of leaving the process behind and starting a replacement beside it.
        """
        proc, tree = self.proc, self._tree
        if proc is None and tree is None:
            return True
        if proc is not None and proc.stdin is not None:
            with contextlib.suppress(Exception):
                proc.stdin.close()
        if not await terminate_process_group(proc, tree):
            self.lost = True
            return False
        await self._close_pipes(proc)
        self.proc = self._tree = None
        self.lost = False
        return True

    async def discard(self) -> None:
        if not await self.kill():
            logger.warning(str(self.unconfirmed()))

    def unconfirmed(self) -> RuntimeError:
        return RuntimeError(
            f"could not confirm that every process started for ACP target '{self.name}' has exited; "
            "it may still be running"
        )

    async def _close_pipes(self, proc: asyncio.subprocess.Process | None) -> None:
        """Read stdout to EOF once the agent is gone, so the pipe transport is not left open."""
        if proc is None or proc.stdout is None:
            return
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.stdout.read(), _CLOSE_TIMEOUT)
