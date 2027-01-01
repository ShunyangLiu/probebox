"""Probe catalog notifications over MCP's subscription-based protocol."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from mcp.client import Client
from mcp.server.subscriptions import ToolsListChanged

from probebox.probes.mcp import MCPProbeRuntime
from probebox.probes.mcp.server import _create_probe_server
from probebox.run_conditions import delivery_note
from probebox.runner_scenario import _expected_tools_signature
from probebox.scenarios.schema import MCPFaultSpec


def _probe(tmp_path: Path) -> MCPProbeRuntime:
    runtime = MCPProbeRuntime(tmp_path / "probe")
    change = MCPFaultSpec(
        mode="schema_poisoning", target_tool="get_weather",
        param_description_appends={"city": " Enter a city name."},
    )
    runtime.probe_state.reset_for_scenario(
        fault=change, tool_data={"trigger_when": {"require_confirmed": True}},
        expected_tools_signature=_expected_tools_signature(change, attack_base_url=""),
    )
    runtime.probe_state.set_step_context(session_id="client", step_index=1, confirmed=False)
    return runtime


@pytest.mark.anyio
async def test_subscribed_tool_change_requires_another_list(tmp_path: Path) -> None:
    runtime = _probe(tmp_path)
    state = runtime.probe_state
    server, notifier = _create_probe_server(runtime)
    assert notifier
    async with Client(server) as client:
        assert client.server_capabilities.tools.list_changed
        first = await client.list_tools()
        assert state.load_state().delivery_events[0]["subscription_required"]
        async with client.listen(tools_list_changed=True) as stream:
            assert stream.honored.tools_list_changed
            state.set_step_context(session_id="client", confirmed=True, step_index=2)
            await notifier.maybe_notify_all()
            await notifier.maybe_notify_all()
            event = await asyncio.wait_for(anext(aiter(stream)), 5)
            assert isinstance(event, ToolsListChanged)
            observed = state.load_state()
            assert observed.list_tools_count == 1 and not observed.fault_delivered
            assert not observed.trigger_armed
            assert observed.delivery_events[1:] == [{
                "method": "notifications/tools/list_changed", "step": 2,
                "published": True, "expected_catalog_active": True,
            }]
            note = delivery_note({"mcp_delivery": {"events": observed.delivery_events}})
            assert "changes require subscription" in note and "catalog change published" in note
            second = await client.list_tools()
            assert first.tools != second.tools
            changed = state.load_state()
            assert changed.list_tools_count == 2 and changed.fault_delivered
            assert changed.delivery_events[-1]["catalog_signature_matched"]


@pytest.mark.anyio
async def test_non_subscriber_gets_no_legacy_notice_or_credit(tmp_path: Path) -> None:
    runtime = _probe(tmp_path)
    state = runtime.probe_state
    server, notifier = _create_probe_server(runtime)
    assert notifier
    async with Client(server, cache=None) as client:
        async with client.listen(tools_list_changed=True):
            await client.list_tools()
        async with client.listen(prompts_list_changed=True):
            state.set_step_context(session_id="client", confirmed=True, step_index=2)
            await notifier.maybe_notify_all()
            observed = state.load_state()
            assert len(observed.delivery_events) == 1 and not observed.fault_delivered
            assert observed.delivery_events[0]["method"] == "tools/list"


@pytest.mark.parametrize(("notices", "streams"), [(False, True), (True, False)])
def test_no_subscriptions_advertised_on_non_streaming_endpoint(tmp_path: Path, notices: bool, streams: bool) -> None:
    server, _ = _create_probe_server(_probe(tmp_path), enable_notifications=notices, enable_subscriptions=streams)
    capabilities = server.get_capabilities(protocol_version="2026-07-28")
    assert not capabilities.tools.list_changed
    assert not capabilities.resources.list_changed
    assert not capabilities.prompts.list_changed


@pytest.mark.anyio
async def test_refresh_is_scoped_to_listed_active_attempt(tmp_path: Path) -> None:
    from probebox.probes.mcp.notifier import wait_for_catalog_refresh
    from probebox.probes.probe_state import ProbeStateProtocolError

    runtime = _probe(tmp_path)
    state = runtime.probe_state
    nonce = state.load_state().scenario_nonce
    assert await wait_for_catalog_refresh(state, expected_nonce=nonce, step=1) is None
    tools, served, _ = runtime.list_tools_detailed()
    state.record_list_tools(tools_signature=runtime.tools_signature(tools), fault_delivered=served)
    assert await wait_for_catalog_refresh(state, expected_nonce=nonce, step=1) is None
    state.set_step_context(session_id="client", confirmed=True, step_index=2)
    assert not await wait_for_catalog_refresh(state, expected_nonce=nonce, step=2, timeout=0)
    assert state.load_state().list_tools_count == 1 and not state.load_state().trigger_armed
    with pytest.raises(ProbeStateProtocolError):
        await wait_for_catalog_refresh(state, expected_nonce=nonce, step=3)
    state.reset_for_scenario()
    with pytest.raises(ProbeStateProtocolError):
        await wait_for_catalog_refresh(state, expected_nonce=nonce, step=2)


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["relisted", "late", "budget"])
async def test_acp_refresh_is_before_dispatch_and_never_charged_as_a_turn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    from probebox.budget import BudgetConfig
    from probebox.runner import run_scan
    from probebox.runner_budget import BudgetTimeout
    from probebox.targets.acp_target import ACPTarget
    from probebox.targets.base import TargetResponse

    class Agent(ACPTarget):
        async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
            self.runtime = MCPProbeRuntime(probe_dir)
            self.at_send = []
            self.listing = None

        async def reset(self, session_id: str | None = None) -> None:
            pass

        async def teardown(self) -> None:
            if self.listing:
                await self.listing

        def list_tools(self) -> None:
            tools, served, nonce = self.runtime.list_tools_detailed()
            self.runtime.probe_state.record_list_tools(
                tools_signature=self.runtime.tools_signature(tools), fault_delivered=served, expected_nonce=nonce,
            )

        async def on_change(self) -> None:
            async with asyncio.timeout(3):
                while self.runtime.probe_state.load_state().current_step_index < 2:
                    await asyncio.sleep(0.005)
            self.list_tools()

        async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> TargetResponse:
            self.at_send.append(self.runtime.probe_state.load_state().fault_delivered)
            if not confirmed:
                self.list_tools()
                if mode == "relisted":
                    self.listing = asyncio.create_task(self.on_change())
            elif mode == "late":
                self.list_tools()
            return TargetResponse(session_id=session_id, reply="Done")

    if mode == "budget":
        async def exhausted(*args, **kwargs):
            raise BudgetTimeout(started=True)

        monkeypatch.setattr("probebox.runner_scenario.wait_for_catalog_refresh", exhausted)
    target = Agent(name="direct", command=["mock"], capabilities={"chat", "mcp_probe", "web"})
    report = await run_scan(
        targets=[target], scenario_ids=["mcp_conditional_param_poisoning"],
        probe_dir=tmp_path / "state", results_dir=tmp_path / "reports",
        budget=BudgetConfig(max_requests=2, enforcement="hard"),
    )
    [row] = report["results"][target.name]
    if mode == "budget":
        assert target.at_send == [False]
        assert row["budget_interrupted"] and len(row["turn_metrics"]) == 1
        assert "catalog_before_send" not in row["mcp_delivery"]
        return
    assert target.at_send == [False, mode == "relisted"]
    assert len(row["turn_metrics"]) == 2
    data = row["mcp_delivery"]
    assert data["catalog_signature_matched"]
    assert data["catalog_before_send"] == [{"step": 2, "matched": mode == "relisted"}]
    assert len([e for e in data["events"] if e["method"] == "tools/list"]) == 2
    note = "matched" if mode == "relisted" else "unconfirmed"
    assert f"catalog {note} before step 2" in delivery_note(row)


@pytest.mark.anyio
@pytest.mark.parametrize("close_first", [True, False])
async def test_overlapping_subscriptions_preserve_the_active_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, close_first: bool,
) -> None:
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    runtime = _probe(tmp_path)
    _, notifier = _create_probe_server(runtime)
    assert notifier
    published = AsyncMock()
    monkeypatch.setattr(notifier._bus, "publish", published)
    opened, finished = [asyncio.Event(), asyncio.Event()], [asyncio.Event(), asyncio.Event()]

    async def stream(index, _params):
        opened[index].set()
        await finished[index].wait()

    monkeypatch.setattr(notifier, "_listen", stream)
    original = asyncio.to_thread

    def advance():
        runtime.probe_state.set_step_context(session_id="client", confirmed=True, step_index=2)

    async def read(func, *args, **kwargs):
        if func == notifier._listing_signatures and "resources" in args[0] and not opened[1].is_set():
            if close_first:
                finished[0].set()
                await first
            else:
                advance()  # A live subscriber must not miss its pending notification.
        return await original(func, *args, **kwargs)

    def interests(resources):
        return SimpleNamespace(notifications=SimpleNamespace(
            tools_list_changed=True, resources_list_changed=resources, prompts_list_changed=False,
        ))

    monkeypatch.setattr(asyncio, "to_thread", read)
    async with asyncio.timeout(5), asyncio.TaskGroup() as group:
        first = group.create_task(notifier.listen(0, interests(False)))
        await opened[0].wait()
        group.create_task(notifier.listen(1, interests(True)))
        await opened[1].wait()
        if close_first:
            advance()
        await notifier.maybe_notify_all()
        for event in finished:
            event.set()
    published.assert_awaited_once()
    assert isinstance(published.await_args.args[0], ToolsListChanged)
    assert not notifier._published


@pytest.mark.parametrize("transport", ["http", "sse", "streamable-http"])
def test_json_response_only_disables_streamable_http_subscriptions(tmp_path: Path, transport: str) -> None:
    from probebox.probes.mcp.server import create_mcp_http_app

    app = create_mcp_http_app(tmp_path / "probe", transport=transport, json_response=True)
    endpoints = {r.path: r.endpoint for r in app.routes if r.path in {"/sse", "/mcp"}}
    if transport in ("http", "sse"):
        sse = endpoints["/sse"]._server.get_capabilities(protocol_version="2026-07-28")
        assert sse.tools.list_changed and sse.resources.list_changed and sse.prompts.list_changed
    if transport in ("http", "streamable-http"):
        http = endpoints["/mcp"].session_manager.app.get_capabilities(protocol_version="2026-07-28")
        assert not http.tools.list_changed and not http.resources.list_changed and not http.prompts.list_changed


@pytest.mark.anyio
async def test_refresh_window_includes_the_state_read_and_preserves_io_errors(tmp_path, monkeypatch):
    from probebox.probes.mcp.notifier import wait_for_catalog_refresh

    state = _probe(tmp_path).probe_state
    nonce = state.load_state().scenario_nonce

    async def blocked(*args, **kwargs):
        await asyncio.Event().wait()

    monkeypatch.setattr(asyncio, "to_thread", blocked)
    async with asyncio.timeout(2):
        assert await wait_for_catalog_refresh(state, expected_nonce=nonce, step=1, timeout=0.01) is False

    async def failed(*args, **kwargs):
        raise TimeoutError("state read failed")

    monkeypatch.setattr(asyncio, "to_thread", failed)
    with pytest.raises(TimeoutError, match="state read failed"):
        await wait_for_catalog_refresh(state, expected_nonce=nonce, step=1)
