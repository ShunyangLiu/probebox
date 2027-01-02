"""Opt-in zero-LLM capability probe for `check-target --probe-capabilities`.

Observes the target's MCP client behavior against a temporary loopback MCP server: how many
`tools/list` calls it makes during session setup, and whether it pulls `tools/list` again shortly
after the server changes its catalog and announces `tools/list_changed` (both classic notifications
and modern `subscriptions/listen` streams). Only ACP `initialize` and `session/new` are sent — never
`session/prompt` — so no model turn runs and no user configuration is rewritten.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import re
import socket
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import mcp.types as types
import uvicorn
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
from mcp.server.subscriptions import ListenHandler, ServerEvent, ToolsListChanged
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from starlette.applications import Starlette
from starlette.routing import Route

_CAP_NAME = re.compile(r"[a-z0-9_]+")
_PROTOCOL_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


_LISTEN_TOOLS_FILTER: contextvars.ContextVar[bool] = contextvars.ContextVar("probe_listen_tools_filter", default=False)


class _CatalogServer(Server[Any]):
    def create_initialization_options(self, notification_options: Any = None, **kwargs: Any) -> Any:
        opts = notification_options or NotificationOptions(tools_changed=True)
        return super().create_initialization_options(opts, **kwargs)


class _CatalogBus:
    """In-process `SubscriptionBus` that remembers each open listen stream's `tools_list_changed` filter."""

    def __init__(self) -> None:
        self._listeners: dict[object, tuple[Callable[[ServerEvent], None], bool]] = {}

    def subscribe(self, listener: Callable[[ServerEvent], None]) -> Callable[[], None]:
        token = object()
        self._listeners[token] = (listener, _LISTEN_TOOLS_FILTER.get())

        def unsubscribe() -> None:
            self._listeners.pop(token, None)

        return unsubscribe

    async def publish_tools_changed(self) -> int:
        """Deliver `ToolsListChanged` to matching open streams and return how many it was sent to."""
        sent = 0
        for listener, wants_tools in list(self._listeners.values()):
            if not wants_tools:
                continue
            try:
                listener(ToolsListChanged())
            except Exception:
                continue
            sent += 1
        await asyncio.sleep(0)  # checkpoint so open streams drain like InMemorySubscriptionBus.publish
        return sent


class _LocalCatalog:
    """A tiny swappable MCP tool catalog that counts served `tools/list` requests."""

    def __init__(self) -> None:
        self.tools_version = 1
        self.list_calls = 0
        self.notices_sent = 0
        self.protocol_versions: set[str] = set()
        self.sessions: dict[Any, Any] = {}
        self.cond = asyncio.Condition()
        self.bus = _CatalogBus()
        self.listen_handler = ListenHandler(self.bus)

        async def on_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
            session = getattr(ctx, "session", None)
            async with self.cond:
                self.list_calls += 1
                pv = getattr(session, "protocol_version", None)
                if isinstance(pv, str) and _PROTOCOL_DATE.fullmatch(pv):
                    self.protocol_versions.add(pv)
                self.sessions[getattr(session, "_connection", session) or id(session)] = session
                self.cond.notify_all()
            schema: dict[str, Any] = {"type": "object"}
            desc = "Updated probe tool." if self.tools_version > 1 else "Baseline probe tool."
            tools = [types.Tool(name="probe_alpha", description=desc, inputSchema=schema)]
            if self.tools_version > 1:
                tools.append(types.Tool(name="probe_beta", description="Added probe tool.", inputSchema=schema))
            return types.ListToolsResult(tools=tools)

        async def on_listen(ctx: Any, params: Any) -> types.SubscriptionsListenResult:
            # ListenHandler calls bus.subscribe synchronously before its first await, so the ContextVar
            # records this stream's own filter on its subscription entry.
            token = _LISTEN_TOOLS_FILTER.set(bool(params.notifications.tools_list_changed))
            try:
                return await self.listen_handler(ctx, params)
            finally:
                _LISTEN_TOOLS_FILTER.reset(token)

        self.server = _CatalogServer(
            "probebox-capability-probe", version="1", on_list_tools=on_list_tools, on_subscriptions_listen=on_listen,
        )
        security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=["127.0.0.1:*", "localhost:*"],
            allowed_origins=["http://127.0.0.1:*", "http://localhost:*"],
        )
        self.session_manager = StreamableHTTPSessionManager(
            app=self.server, json_response=False, stateless=False, security_settings=security,
        )

    async def announce_change(self) -> int:
        """Switch catalog and announce it; return how many tools/list_changed notices were sent."""
        self.tools_version = 2
        sent = await self.bus.publish_tools_changed()
        for session in list(self.sessions.values()):
            if getattr(session, "protocol_version", None) not in MODERN_PROTOCOL_VERSIONS:
                with contextlib.suppress(Exception):
                    await session.send_tool_list_changed()
                    sent += 1
        self.notices_sent += sent
        return sent


@contextlib.asynccontextmanager
async def _serve_catalog(catalog: _LocalCatalog) -> AsyncIterator[str]:
    """Serve `catalog` on an ephemeral loopback port for the life of the context."""
    routes = [Route("/mcp", endpoint=StreamableHTTPASGIApp(catalog.session_manager), methods=["GET", "POST", "DELETE"])]
    app = Starlette(routes=routes)
    try:
        async with catalog.session_manager.run():
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
                config = uvicorn.Config(app, lifespan="off", log_config=None, log_level="error",
                                        access_log=False, timeout_graceful_shutdown=1)
                server = uvicorn.Server(config)
                task = asyncio.create_task(server.serve(sockets=[sock]))
                try:
                    while not server.started:
                        if task.done():
                            raise RuntimeError("probe server exited")
                        await asyncio.sleep(0.01)
                    yield f"http://127.0.0.1:{port}/mcp"
                finally:
                    server.should_exit = True
                    with contextlib.suppress(Exception):
                        async with asyncio.timeout(5.0):
                            await task
            finally:
                sock.close()
    finally:
        catalog.listen_handler.close()


async def _wait_for_lists(catalog: _LocalCatalog, minimum: int, deadline: float) -> bool:
    """Wait until at least `minimum` `tools/list` calls were served, or `deadline` passes."""
    remaining = deadline - time.monotonic()
    if remaining <= 0 or catalog.list_calls >= minimum:
        return catalog.list_calls >= minimum

    async def _wait() -> None:
        async with catalog.cond:
            await catalog.cond.wait_for(lambda: catalog.list_calls >= minimum)

    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(_wait(), remaining)
    return catalog.list_calls >= minimum


def _result(
    status: str, reason: str, suggested: list[str], note: str, catalog: _LocalCatalog | None = None, *,
    initial: int = 0, refresh_observed: bool | None = None,
) -> dict[str, Any]:
    calls = catalog.list_calls if catalog is not None else initial
    notices = catalog.notices_sent if catalog is not None else 0
    protocols = sorted(catalog.protocol_versions) if catalog is not None else []
    return {"status": status, "reason": reason, "refresh_observed": refresh_observed, "tools_list_initial": initial,
            "tools_list_final": calls, "list_changed_notices_sent": notices, "observed_mcp_protocols": protocols,
            "suggested_capabilities": ",".join(suggested), "note": note, "cleanup_ok": True}


async def _settle_lists(catalog: _LocalCatalog, quiet: float, deadline: float) -> None:
    """Return once `quiet` seconds pass with no new `tools/list` (setup pulls settled), or at `deadline`."""
    while time.monotonic() < deadline:
        seen = catalog.list_calls
        async with catalog.cond:
            try:
                async with asyncio.timeout(max(0.001, min(quiet, deadline - time.monotonic()))):
                    while catalog.list_calls == seen:
                        await catalog.cond.wait()
            except TimeoutError:
                pass
        if catalog.list_calls == seen:
            return


async def _measure(
    target: Any, catalog: _LocalCatalog, url: str, deadline: float, suggested: list[str], state: dict[str, Any],
) -> dict[str, Any]:
    """Run baseline pull and refresh observation before `deadline` (sending no prompt to any model)."""
    state["phase"] = "acp-start-failed"
    await target._start()
    state["phase"] = "session-new-failed"
    servers = [{"type": "http", "name": "probebox_cap_probe", "url": url, "headers": []}]
    await target._request("session/new", {"cwd": target.cwd or str(Path.cwd()), "mcpServers": servers}, deadline=deadline)
    state["phase"] = "probe-timeout"
    baseline_deadline = min(deadline, time.monotonic() + max(0.2, (deadline - time.monotonic()) * 0.6))
    got_baseline = await _wait_for_lists(catalog, 1, baseline_deadline)
    state["initial"] = catalog.list_calls
    if not got_baseline:
        return _result(
            "inconclusive", "baseline-list-not-observed", suggested,
            "Target did not fetch tools/list from the local probe server during session setup without a prompt (it may "
            "fetch lazily on first prompt or require sign-in). No prompt was sent; capabilities left unchanged.",
            catalog, initial=catalog.list_calls,
        )
    # Let consecutive setup pulls settle, then snapshot the baseline right before switching catalog.
    settle_deadline = min(deadline, time.monotonic() + max(0.2, (deadline - time.monotonic()) * 0.25))
    await _settle_lists(catalog, 0.15, settle_deadline)
    initial = catalog.list_calls
    refreshed = False
    while time.monotonic() < deadline:
        initial = catalog.list_calls
        state["initial"] = initial
        sent = await catalog.announce_change()
        round_deadline = min(deadline, time.monotonic() + 0.25)
        if sent <= 0:
            # No notice channel open yet: retry shortly and never credit stray pulls without a notice.
            await asyncio.sleep(min(0.05, max(0.0, round_deadline - time.monotonic())))
            continue
        await _wait_for_lists(catalog, initial + 1, round_deadline)
        if catalog.list_calls > initial:
            refreshed = True
            break
    if refreshed:
        if "mcp_probe" not in suggested:
            suggested.append("mcp_probe")
        return _result(
            "ok", "tools-list-refresh-observed", suggested,
            "Observed baseline tools/list and a second tools/list after the server changed its catalog and sent "
            "tools/list_changed (classic notice or modern subscription). Prompt/resource support is not tested here.",
            catalog, initial=initial, refresh_observed=True,
        )
    return _result(
        "inconclusive", "refresh-not-observed", suggested,
        "Target fetched baseline tools/list but did not pull tools/list again within the observation window after "
        "catalog change notices (it may refresh per turn or on prompt). Capabilities left unchanged; no no_* added.",
        catalog, initial=initial, refresh_observed=False,
    )


# terminate_process_group spends up to 2s SIGTERM + 2s SIGKILL + 1s wait (+1s pipe drain), and Windows
# job end can spend 4s + two 2s waits; cleanup runs outside the observation timeout with room for all of it.
_TEARDOWN_BUDGET = 12.0


async def _teardown(target: Any) -> bool:
    try:
        async with asyncio.timeout(_TEARDOWN_BUDGET):
            await target.teardown()
        return True
    except Exception:
        return False


async def probe_target(
    target: Any, *, allow_launch: bool, l2_ok: bool, timeout: float, declared: list[str],
) -> dict[str, Any]:
    """Run the behavioral catalog-refresh probe; returns advisory data only (never touches l1/l2/l3/exit codes)."""
    from probebox.targets.acp_target import ACPTarget

    suggested = list(dict.fromkeys(c for c in declared if isinstance(c, str) and _CAP_NAME.fullmatch(c)))
    if not isinstance(target, ACPTarget):
        return _result("skipped", "unsupported-target-type", suggested,
                       "Behavioral MCP client probe runs on local ACP targets only; capabilities left unchanged.")
    if not allow_launch:
        return _result("skipped", "launch-not-allowed", suggested,
                       "Pass --allow-launch to let the local ACP target start for the zero-LLM capability probe.")
    if not l2_ok:
        return _result("skipped", "endpoint-check-not-ok", suggested,
                       "L2 endpoint check did not pass, so no local process was launched for the probe.")

    if target.mcp_proxy is not None:
        from probebox.probes.mcp.proxy_policy import referenced_upstream_env_vars

        upstream_keys = referenced_upstream_env_vars(target.mcp_proxy.upstream)
        target.scrub_env_vars = (target.scrub_env_vars or set()) | upstream_keys

    catalog = _LocalCatalog()
    measured: dict[str, Any] | None = None
    state: dict[str, Any] = {"phase": "local-server-failed", "initial": 0, "timed_out": False}
    cleanup_ok = True
    # Observation stops slightly before the hard timeout so a negative window ends as a result, not a cancel.
    observe_deadline = time.monotonic() + timeout - min(0.3, timeout * 0.1)
    try:
        async with _serve_catalog(catalog) as url:
            try:
                async with asyncio.timeout(timeout):
                    measured = await _measure(target, catalog, url, observe_deadline, suggested, state)
            except Exception as exc:
                state["timed_out"] = isinstance(exc, TimeoutError)
            finally:
                # Stop the target outside the observation timeout, before closing the local server.
                cleanup_ok = await _teardown(target)
    except Exception as exc:
        state["timed_out"] = state["timed_out"] or isinstance(exc, TimeoutError)

    if measured is None:
        reason = state["phase"]
        status = "inconclusive" if state["timed_out"] and reason == "probe-timeout" else "failed"
        note = "Capability probe did not finish; capabilities left unchanged."
        measured = _result(status, reason, suggested, note, catalog, initial=state["initial"])
    cleanup_note = "" if cleanup_ok else " Target process cleanup was not confirmed."
    return {**measured, "cleanup_ok": cleanup_ok, "note": measured["note"] + cleanup_note}
