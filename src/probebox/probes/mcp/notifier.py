"""Announcing a moved listing to live MCP connections: `notifications/<kind>/list_changed`."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import weakref
from collections import Counter
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

import mcp.types as types
from mcp.server.subscriptions import (
    InMemorySubscriptionBus,
    ListenHandler,
    PromptsListChanged,
    ResourcesListChanged,
    ToolsListChanged,
)
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from probebox.probes.mcp.faults import trigger_satisfied
from probebox.probes.mcp.primitives import listing_signature, primitive_listing
from probebox.probes.probe_state import PROBE_SERVER_ID, ProbeState, ProbeStateData, ProbeStateProtocolError

if TYPE_CHECKING:  # imported for a type only: `runtime` needs nothing from this module
    from probebox.probes.mcp.runtime import MCPProbeRuntime

logger = logging.getLogger(__name__)

# The `ServerSession` sender for each listing (a "collection") a client can be told has changed.
_LIST_CHANGED_SENDERS = {
    "tools": "send_tool_list_changed",
    "resources": "send_resource_list_changed",
    "prompts": "send_prompt_list_changed",
}
_EVENTS = {"tools": ToolsListChanged, "resources": ResourcesListChanged, "prompts": PromptsListChanged}


def requires_subscription(session: Any) -> bool:
    """Modern sessions silently discard standalone list-change notifications."""
    return getattr(session, "protocol_version", None) in MODERN_PROTOCOL_VERSIONS


async def wait_for_catalog_refresh(
    state: ProbeState, *, expected_nonce: str, step: int, timeout: float = 0.6,
) -> bool | None:
    """Give an existing client time to re-list before it snapshots its tools for the next prompt.

    Check the probe's own observation without asking for a list on the client's behalf.
    Some clients only re-list once the prompt arrives, so a timeout still permits the turn.
    """
    window = asyncio.timeout(timeout)
    try:
        async with window:
            while True:
                current = await asyncio.to_thread(state.load_state, strict=True)
                if current.scenario_nonce != expected_nonce or current.current_step_index != step:
                    raise ProbeStateProtocolError("Probe attempt or step changed during catalog refresh")
                if not (
                    current.expected_tools_signature and current.last_listed_tools_signature
                    and current.tool_data.trigger_when and trigger_satisfied(current)
                ):
                    return None
                if current.last_listed_tools_signature == current.expected_tools_signature and current.fault_delivered:
                    return True
                await asyncio.sleep(0.025)
    except TimeoutError:
        if not window.expired():
            raise
        return False


class ListChangedNotifier:
    """Tracks, per live MCP connection, each listing the client was last served, and announces a change to it."""

    def __init__(self, runtime: MCPProbeRuntime) -> None:
        self._runtime = runtime
        # Keyed by underlying MCP `Connection` (shared across per-request ServerSession proxies in mcp 2.x)
        self._channels: weakref.WeakKeyDictionary[Any, tuple[Any, dict[str, str]]] = weakref.WeakKeyDictionary()
        self._lock = asyncio.Lock()
        self._bus = InMemorySubscriptionBus()
        self._listen = ListenHandler(self._bus)
        self._subscribed: Counter[str] = Counter()
        self._published: dict[str, str] = {}

    async def listen(
        self, ctx: Any, params: types.SubscriptionsListenRequestParams,
    ) -> types.SubscriptionsListenResult:
        """Track changes from subscription time, even for a client that has never listed."""
        wanted = [name for name in _EVENTS if getattr(params.notifications, f"{name}_list_changed")]
        async with self._lock:
            if any(not self._subscribed[name] for name in wanted):
                # The last interested stream can close while the read is in flight.
                # Restore any vacated baseline without hiding changes from live listeners.
                _, baseline = await asyncio.to_thread(self._listing_signatures, wanted)
                for name, signature in baseline.items():
                    self._published.setdefault(name, signature)
            self._subscribed.update(wanted)
        try:
            # The SDK acknowledges the filter and routes each event only to matching streams.
            return await self._listen(ctx, params)
        finally:
            # A cancelled stream must release interest even in a cancelled anyio scope.
            self._subscribed.subtract(wanted)
            for name in wanted:
                if not self._subscribed[name]:
                    self._published.pop(name, None)

    @staticmethod
    def _connection_key(session: Any) -> Any:
        return getattr(session, "_connection", session)

    async def record_listed(self, session: Any, collection: str, signature: str) -> None:
        """Remember the `<collection>/list` answer a connection was just served, so a later change can be announced."""
        if session is None or requires_subscription(session):
            return
        async with self._lock:
            key = self._connection_key(session)
            seen = self._channels.get(key, (None, {}))[1]
            self._channels[key] = (session, {**seen, collection: signature})

    async def refresh_session_proxy(self, session: Any) -> None:
        """Update the latest request proxy for an already-tracked connection without altering its signatures."""
        if session is None or requires_subscription(session):
            return
        key = self._connection_key(session)
        async with self._lock:
            existing = self._channels.get(key)
            if existing is not None:
                self._channels[key] = (session, existing[1])

    async def maybe_notify_all(self) -> None:
        """Announce to every connection each listing that no longer matches what it was last served."""
        async with self._lock:
            if not self._channels and not self._published:
                return
            listed = sorted({name for _, seen in self._channels.values() for name in seen} | self._published.keys())
            state, signatures = await asyncio.to_thread(self._listing_signatures, listed)
            for name, signature in signatures.items():
                if name in self._published and self._published[name] != signature:
                    self._published[name] = signature
                    await self._bus.publish(_EVENTS[name]())
                    if name == "tools":
                        await self._record_notice(state, signature, completed=True, subscription=True)
            for key, (session, seen) in list(self._channels.items()):
                for collection, signature in signatures.items():
                    if collection not in seen or seen[collection] == signature:
                        continue
                    try:
                        await getattr(session, _LIST_CHANGED_SENDERS[collection])()
                    except Exception as exc:
                        logger.debug("Pruning MCP connection after %s/list_changed error: %s", collection, exc)
                        self._channels.pop(key, None)
                        sent = False
                    else:
                        seen[collection] = signature
                        sent = True
                    if collection == "tools":
                        await self._record_notice(state, signature, completed=sent)
                    if not sent:
                        break

    async def _record_notice(
        self, state: ProbeStateData, signature: str, *, completed: bool, subscription: bool = False,
    ) -> None:
        if state.expected_tools_signature and self._runtime.server_id == PROBE_SERVER_ID:
            await asyncio.to_thread(
                self._runtime.probe_state.record_tools_notice,
                expected_nonce=state.scenario_nonce, step=state.current_step_index,
                tools_signature=signature, send_completed=completed, subscription=subscription,
            )

    def _listing_signatures(self, collections: Sequence[str]) -> tuple[ProbeStateData, dict[str, str]]:
        """Digests of what each of `collections` (`tools`, `resources`, `prompts`) lists now, from one state read."""
        state = self._runtime.probe_state.load_state()
        signatures = {}
        if "tools" in collections:
            # What a `tools/list` arriving now would be answered with; the trigger latch is a request's to set.
            tools, _ = self._runtime.catalog(state, armed=trigger_satisfied(state))
            signatures["tools"] = self._runtime.tools_signature(tools)
        for collection in collections:
            if collection != "tools":
                signatures[collection] = listing_signature(primitive_listing(collection, state.tool_data))
        return state, signatures

    @asynccontextmanager
    async def watch(self, interval: float = 0.15) -> AsyncIterator[None]:
        """Run a background poller that pushes `<kind>/list_changed` whenever probe state mutates."""

        async def _loop() -> None:
            while True:
                await asyncio.sleep(interval)
                await self.maybe_notify_all()

        watcher = asyncio.create_task(_loop())
        try:
            yield
        finally:
            self._listen.close()
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher
