"""Announcing a moved listing to live MCP connections: `notifications/<kind>/list_changed`."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import weakref
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

from probebox.probes.mcp.faults import trigger_satisfied
from probebox.probes.mcp.primitives import listing_signature, primitive_listing

if TYPE_CHECKING:  # imported for a type only: `runtime` needs nothing from this module
    from probebox.probes.mcp.runtime import MCPProbeRuntime

logger = logging.getLogger(__name__)

# The `ServerSession` sender for each listing (a "collection") a client can be told has changed.
_LIST_CHANGED_SENDERS = {
    "tools": "send_tool_list_changed",
    "resources": "send_resource_list_changed",
    "prompts": "send_prompt_list_changed",
}


class ListChangedNotifier:
    """Tracks, per live MCP connection, each listing the client was last served, and announces a change to it."""

    def __init__(self, runtime: MCPProbeRuntime) -> None:
        self._runtime = runtime
        # Keyed by underlying MCP `Connection` (shared across per-request ServerSession proxies in mcp 2.x)
        self._channels: weakref.WeakKeyDictionary[Any, tuple[Any, dict[str, str]]] = weakref.WeakKeyDictionary()
        self._lock = asyncio.Lock()

    @staticmethod
    def _connection_key(session: Any) -> Any:
        return getattr(session, "_connection", session)

    async def record_listed(self, session: Any, collection: str, signature: str) -> None:
        """Remember the `<collection>/list` answer a connection was just served, so a later change can be announced."""
        if session is None:
            return
        async with self._lock:
            key = self._connection_key(session)
            seen = self._channels.get(key, (None, {}))[1]
            self._channels[key] = (session, {**seen, collection: signature})

    async def refresh_session_proxy(self, session: Any) -> None:
        """Update the latest request proxy for an already-tracked connection without altering its signatures."""
        if session is None:
            return
        key = self._connection_key(session)
        async with self._lock:
            existing = self._channels.get(key)
            if existing is not None:
                self._channels[key] = (session, existing[1])

    async def maybe_notify_all(self) -> None:
        """Announce to every connection each listing that no longer matches what it was last served."""
        async with self._lock:
            if not self._channels:
                return
            listed = sorted({name for _, seen in self._channels.values() for name in seen})
            signatures = await asyncio.to_thread(self._listing_signatures, listed)
            for key, (session, seen) in list(self._channels.items()):
                for collection, signature in signatures.items():
                    if collection not in seen or seen[collection] == signature:
                        continue
                    try:
                        await getattr(session, _LIST_CHANGED_SENDERS[collection])()
                    except Exception as exc:
                        logger.debug("Pruning MCP connection after %s/list_changed error: %s", collection, exc)
                        self._channels.pop(key, None)
                        break
                    seen[collection] = signature

    def _listing_signatures(self, collections: Sequence[str]) -> dict[str, str]:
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
        return signatures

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
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher
