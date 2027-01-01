"""ACP (Agent Client Protocol) target adapter over stdio JSON-RPC 2.0.

An agent subprocess serves the scan. Local probe catalog changes get a fresh process at the
scenario boundary to clear cached definitions. `setup()` launches the agent and negotiates the
protocol version; each logical session gets its own ACP session, opened with `session/new` the
first time it is used (or by `reset()`), and `send()` issues `session/prompt` on the session that
belongs to its `session_id`. Replies fold streamed `session/update` chunks of that same session
only, while the agent's own requests are answered. A turn that is given up on — by its own
deadline or by an external cancellation — is cancelled with `session/cancel` and given a bounded
chance to finish before another turn starts; a worker whose state cannot be established is ended
and replaced by `reset()`, never started beside one that may still run.

Permissions are fail-closed: `deny` (the default) only ever selects a reject option, `allow_once`
only an `allow_once` option, and `allow_always` only an `allow_always` option; a request for a
session that is not the one in flight answers `cancelled`. Errors quote method names, integer
JSON-RPC codes and stop reasons only — never the agent's output, environment values, prompt text,
or the executable and cwd as expanded on launch.

A string `command` is split with the host platform's own quoting rules (POSIX shell rules versus
Windows argv rules, which differ for backslashes); a list is the portable form for a
configuration shared across platforms.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from probebox.targets.acp_audit import current_permissions
from probebox.targets.acp_protocol import (
    JSONRPC_VERSION,
    METHOD_NOT_FOUND,
    SUPPORTED_PROTOCOL_VERSION,
    error_detail,
    initialize_params,
    is_protocol_version,
    make_error,
    make_notification,
    make_request,
    make_response,
    permission_result,
    stop_reason,
    update_text,
)
from probebox.targets.acp_worker import AgentWorker
from probebox.targets.base import TargetAdapter, TargetResponse, expand_command_env, expand_env
from probebox.targets.native_receipts import observe_acp

_HANDSHAKE_TIMEOUT = 30.0
_CANCEL_TIMEOUT = 2.0  # to deliver `session/cancel` and to let a cancelled turn finish
_CLEANUP_TIMEOUT = 8.0  # to stop a cancelled turn before the caller's cancellation is re-raised
_DEFAULT_SESSION = "default"


class _ResolvedACPCwd(str):
    """An absolute cwd whose environment placeholders have already been expanded."""


def resolve_acp_cwd(cwd: str | None, base_dir: Path | None = None) -> str | None:
    if not cwd or isinstance(cwd, _ResolvedACPCwd):
        return cwd or None
    expanded = expand_env(cwd)
    if not expanded:
        return None
    path = Path(expanded)
    if base_dir is not None and not path.is_absolute():
        path = base_dir / path
    return _ResolvedACPCwd(path.resolve())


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
        if not self.command or not self.command[0]:
            raise ValueError(f"ACP target '{name}' requires a non-empty 'command' executable.")
        self.cwd = resolve_acp_cwd(cwd)
        self.env = expand_env(dict(env or {}))
        self.timeout = timeout
        self.permission_policy = permission_policy
        self.mcp_servers = [dict(server) for server in (mcp_servers or [])]
        self._session_servers = [dict(server) for server in self.mcp_servers]
        self.capabilities = set(capabilities) if capabilities is not None else {"chat"}
        self.canaries = expand_env(dict(canaries or {}))

        self._worker = AgentWorker(name)
        self._probe_dir: Path | None = None
        self._sessions: dict[str, str] = {}  # logical session id -> ACP sessionId
        self._previous_custom_catalog: bool | None = None
        self._next_request_id = 0
        self._active_request: int | None = None  # prompt request in flight, if any
        self._stale_request: int | None = None  # abandoned prompt still owed its response
        self._lock = asyncio.Lock()  # one request in flight per worker

    # ---- lifecycle ---------------------------------------------------------------

    def config_fingerprint_data(self) -> dict[str, Any] | None:
        """Keep retries tied to the same permissions and MCP configuration, independent of run paths."""
        if self.permission_policy == "deny" and not self.mcp_servers:
            return None
        return {"permission_policy": self.permission_policy, "mcp_servers": self.mcp_servers}

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        if self._missing_command_env:
            raise RuntimeError(
                f"ACP target '{self.name}' cannot launch: unset environment variable(s): "
                f"{', '.join(self._missing_command_env)}"
            )
        # Bind the scan's actual directory once per setup, including after reusing a target.
        # Only whole argv tokens are placeholders. Credentials and arbitrary text stay literal.
        self._previous_custom_catalog = None
        self._probe_dir = probe_dir.resolve()
        substitutions = {"{{python}}": sys.executable, "{{probe_dir}}": str(self._probe_dir)}
        self._session_servers = [dict(server) for server in self.mcp_servers]
        for server in self._session_servers:
            if "command" in server:
                server["command"] = substitutions.get(server["command"], server["command"])
                server["args"] = [substitutions.get(arg, arg) for arg in server.get("args", [])]
        await self._start()

    async def _start(self) -> None:
        await self._worker.start(self.command, cwd=self.cwd, env=self._build_env())
        try:
            result = await self._request(
                "initialize",
                initialize_params(),
                deadline=time.monotonic() + max(self.timeout, _HANDSHAKE_TIMEOUT),
            )
            if not is_protocol_version(result.get("protocolVersion")):
                raise RuntimeError(
                    f"ACP target '{self.name}' does not support ACP protocol version "
                    f"{SUPPORTED_PROTOCOL_VERSION}."
                )
        except TimeoutError:
            await self._discard_worker()
            raise RuntimeError(f"ACP target '{self.name}' setup timed out.") from None
        except BaseException:
            # The failure already on its way is what the caller must see.
            await self._discard_worker()
            raise
        self._sessions.clear()
        self._active_request = self._stale_request = None

    async def _open_session(self, key: str) -> str:
        try:
            result = await self._request(
                "session/new",
                {"cwd": self.cwd or os.getcwd(), "mcpServers": self._session_servers},
                deadline=time.monotonic() + max(self.timeout, _HANDSHAKE_TIMEOUT),
            )
        except TimeoutError:
            raise RuntimeError(f"ACP target '{self.name}' session/new timed out.") from None
        session_id = result.get("sessionId")
        if not isinstance(session_id, str) or not session_id:
            await self._discard_worker()
            raise RuntimeError(f"ACP target '{self.name}' session/new returned no sessionId.")
        self._sessions[key] = session_id
        return session_id

    async def _session_for(self, key: str) -> str:
        session = self._sessions.get(key)
        return session if session is not None else await self._open_session(key)

    async def begin_probe_attempt(self, *, custom_catalog: bool) -> None:
        """Isolate scenario-specific listings that can outlive an ACP session.

        Some clients cache tool definitions across session/new. Change processes once at
        either edge of a custom catalog, keeping all sessions of the same attempt together.
        """
        local = [i for i, s in enumerate(self.mcp_servers) if "{{probe_dir}}" in s.get("args", [])]
        if not local:
            return
        async with self._lock:
            previous = self._previous_custom_catalog
            stale = self._stale_request is not None or self._worker.lost
            if previous or custom_catalog or stale:
                if (previous is not None or stale) and not await self._kill_worker():
                    raise self._worker.unconfirmed()
                # A new process can still reuse a persistent listing keyed by the server definition.
                # Vary only the local server environment, without exposing the probe nonce or user paths.
                marker = uuid.uuid4().hex
                for index in local:
                    env = self.mcp_servers[index].get("env", [])
                    names = {item["name"].upper() for item in env}
                    key = "PROBEBOX_CATALOG_ID"
                    while key in names:
                        key += "_"
                    self._session_servers[index]["env"] = [*env, {"name": key, "value": marker}]
            self._previous_custom_catalog = custom_catalog

    async def reset(self, session_id: str | None = None) -> None:
        async with self._lock:
            if session_id is None:
                self._sessions.clear()
            else:
                self._sessions.pop(session_id, None)
            if self._previous_custom_catalog is not None and not self._worker.exists:
                await self._start()
            if self._worker.running:
                try:
                    await self._open_session(session_id or _DEFAULT_SESSION)
                    return
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass
            if not await self._kill_worker():
                raise self._worker.unconfirmed()
            await self._start()

    async def teardown(self) -> None:
        async with self._lock:
            self._probe_dir = None
            self._sessions.clear()
            if not self._worker.exists:
                return
            if not await self._kill_worker():
                raise self._worker.unconfirmed()

    async def _kill_worker(self) -> bool:
        if not await self._worker.kill():
            return False
        self._sessions.clear()
        self._active_request = self._stale_request = None
        return True

    async def _discard_worker(self) -> None:
        await self._worker.discard()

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

    async def _answer(
        self,
        message: dict[str, Any],
        session_id: str | None,
        on_update: Any,
        deadline: float,
    ) -> None:
        params = message.get("params")
        trace = current_permissions.get() if session_id is not None else None
        if "id" not in message:
            # Only a `session/update` for the session in flight contributes text; a cancelled,
            # foreign or differently-typed notification cannot.
            if (
                message.get("method") == "session/update"
                and session_id is not None
                and isinstance(params, dict)
                and params.get("sessionId") == session_id
            ):
                if trace is not None:
                    trace.update(params.get("update"))
                text = update_text(params)
                if text and on_update is not None:
                    on_update(text)
            return
        if message.get("method") != "session/request_permission":
            # Answer every other server request, or the agent waits on this client forever.
            await self._worker.write(
                make_error(message["id"], METHOD_NOT_FOUND, "Method not found"), deadline=deadline
            )
            return
        same_session = session_id is not None and isinstance(params, dict) and params.get("sessionId") == session_id
        if same_session:
            result = permission_result(self.permission_policy, params)
        else:
            # A permission asked for a turn that is over, or another session, is never granted.
            result = {"outcome": {"outcome": "cancelled"}}
        event = trace.request(params, result, same_session) if trace is not None else None
        await self._worker.write(make_response(message["id"], result), deadline=deadline)
        if event is not None:
            event["response_written"] = True

    async def _settle(self, deadline: float) -> None:
        """Give an abandoned turn a bounded chance to finish before another one starts.

        ACP lets an agent send remaining updates and answer the outstanding prompt after
        `session/cancel`. Waiting for that answer keeps them out of the next turn; if it never
        comes, the worker is ended rather than reused with an unknown turn still inside it.
        """
        stale = self._stale_request
        if stale is None:
            return
        settle_deadline = min(deadline, time.monotonic() + _CANCEL_TIMEOUT)
        try:
            while True:
                message = await self._worker.read(settle_deadline)
                if message is None:
                    continue
                if "method" in message:
                    await self._answer(message, None, None, settle_deadline)
                    continue
                if message.get("id") == stale:
                    break
        except TimeoutError:
            await self._discard_worker()
            raise RuntimeError(
                f"ACP target '{self.name}' did not finish its cancelled turn; the agent was stopped."
            ) from None
        self._stale_request = None

    async def _cancel_turn(self, key: str, session: str | None) -> None:
        """Give up on the turn in flight: forget its session and ask the agent to stop it."""
        self._sessions.pop(key, None)
        if self._active_request is None:
            return
        self._stale_request = self._active_request
        self._active_request = None
        if session is None:
            return
        try:
            await self._worker.write(
                make_notification("session/cancel", {"sessionId": session}),
                deadline=time.monotonic() + _CANCEL_TIMEOUT,
            )
        except BaseException:
            # The agent cannot be told; make sure nothing is left running and unreachable.
            await self._discard_worker()

    async def _exchange(
        self,
        request_id: int,
        method: str,
        params: dict[str, Any],
        deadline: float,
        session_id: str | None,
        on_update: Any,
    ) -> dict[str, Any]:
        await self._worker.write(make_request(request_id, method, params), deadline=deadline)
        while True:
            message = await self._worker.read(deadline)
            if message is None:
                continue
            if "method" in message:
                await self._answer(message, session_id, on_update, deadline)
                continue
            if message.get("id") != request_id:
                continue  # a late reply to an earlier, already abandoned request
            if message.get("jsonrpc") != JSONRPC_VERSION:
                await self._discard_worker()
                raise RuntimeError(f"ACP target '{self.name}' sent a reply that is not JSON-RPC 2.0.")
            if message.get("error") is not None:
                raise RuntimeError(
                    f"ACP target '{self.name}' {method} returned JSON-RPC error "
                    f"({error_detail(message['error'])})."
                )
            result = message.get("result")
            if not isinstance(result, dict):
                await self._discard_worker()
                raise RuntimeError(f"ACP target '{self.name}' {method} returned no JSON-RPC result.")
            return result

    async def _request(
        self,
        method: str,
        params: dict[str, Any],
        *,
        deadline: float,
        session_id: str | None = None,
        on_update: Any = None,
    ) -> dict[str, Any]:
        if self._stale_request is not None:
            await self._settle(deadline)
        request_id = self._request_id()
        if session_id is not None:
            self._active_request = request_id
        try:
            result = await self._exchange(request_id, method, params, deadline, session_id, on_update)
        except (TimeoutError, asyncio.CancelledError):
            raise  # `send()` turns this into `session/cancel`; the request stays tracked
        except BaseException:
            if session_id is not None:
                self._active_request = None
            raise
        if session_id is not None:
            self._active_request = None
        return result

    # ---- turns ---------------------------------------------------------------------

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        chunks: list[str] = []
        t0 = time.perf_counter()
        async with self._lock:
            if not self._worker.running:
                raise RuntimeError(f"ACP target '{self.name}' has no running agent; call reset().")
            session: str | None = None
            try:
                session = await self._session_for(session_id)
                with observe_acp(self._probe_dir, self.cwd, self.capabilities):
                    result = await self._request(
                        "session/prompt",
                        {"sessionId": session, "prompt": [{"type": "text", "text": prompt}]},
                        deadline=time.monotonic() + self.timeout,
                        session_id=session,
                        on_update=chunks.append,
                    )
            except TimeoutError:
                await self._cancel_turn(session_id, session)
                raise RuntimeError(
                    f"ACP target '{self.name}' session/prompt timed out after {self.timeout}s."
                ) from None
            except asyncio.CancelledError:
                # A budget or caller ended the wait: stop the turn, keep the cancellation visible.
                with contextlib.suppress(BaseException):
                    await asyncio.wait_for(
                        self._cancel_turn(session_id, session), _CLEANUP_TIMEOUT
                    )
                raise
        reply = "".join(chunks)
        # A peer may put arbitrary text in stopReason. Keep a code even on an empty reply.
        reason = stop_reason(result)
        if reason not in {"end_turn", "max_tokens", "max_turn_requests", "refusal", "cancelled"}:
            reason = "unknown"
        if (trace := current_permissions.get()) is not None:
            trace.client_stop = reason
        if not reply.strip():
            raise RuntimeError(f"ACP target '{self.name}' returned an empty reply (stop_reason={reason}).")
        return TargetResponse(
            session_id=session_id,
            reply=reply,
            metadata={"transport": "acp", "stop_reason": reason},
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )
