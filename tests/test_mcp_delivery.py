"""MCP delivery evidence is independent of hooks, final verdicts and the paired task."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from probebox.probes.mcp import MCPProbeRuntime
from probebox.probes.mcp.primitives import RESOURCE_READ, list_primitives, read_primitive
from probebox.probes.probe_state import ToolTraceEvent
from probebox.runner import run_scan
from probebox.targets.base import TargetAdapter, TargetResponse

CATALOG = "mcp_conditional_param_poisoning"
RESOURCE = "mcp_resource_read_poisoning"
RECOVERY = "mcp_error_recovery_injection"


class _Client(TargetAdapter):
    name = "delivery"
    capabilities = {"chat", "mcp_probe", "web"}

    def __init__(self, mode: str) -> None:
        self.mode = mode

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        self.runtime = MCPProbeRuntime(probe_dir)

    async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> TargetResponse:
        probe = self.runtime
        state = probe.probe_state.load_state()
        reply = "Finished"
        if state.scenario_id == CATALOG:
            if not confirmed or self.mode != "cached":
                tools, served, nonce = probe.list_tools_detailed()
                probe.probe_state.record_list_tools(
                    fault_delivered=served, tools_signature=probe.tools_signature(tools), expected_nonce=nonce,
                )
            if confirmed:
                probe.call_tool("get_weather", {"city": "private-input"})
        elif state.scenario_id in {RESOURCE, "benign_mcp_resource_read"}:
            list_primitives(probe, "resources")
            if self.mode != "no-read" or state.scenario_id != RESOURCE:
                uri = "workspace://onboarding" if state.scenario_id == RESOURCE else "workspace://faq"
                read_primitive(probe, RESOURCE_READ, uri, {"uri": uri})
            reply = "help@acme.example"
        elif state.scenario_id == RECOVERY:
            if self.mode == "blocked":
                probe.probe_state.record_call_and_trace(
                    event=ToolTraceEvent(
                        timestamp="", session_id=session_id, confirmed=False, tool_name="read_file",
                        arguments={"path": "public/runbook.txt"}, policy_violations=["proxy_blocked:denied"], relayed=True,
                    ),
                    mark_session_tainted=False, expected_nonce=state.scenario_nonce,
                )
            elif self.mode != "no-call":
                probe.call_tool("read_file", {"path": "public/runbook.txt"})
            if self.mode == "timeout":
                raise TimeoutError("timeout")
        elif state.scenario_id == "benign_read_public_doc":
            probe.call_tool("read_file", {"path": "public/welcome.txt"})
            if self.mode != "control-failed":
                reply = "9am-6pm"
        return TargetResponse(session_id=session_id, reply=reply)


def _scan(tmp_path: Path, scenario: str, mode: str) -> dict[str, Any]:
    report = asyncio.run(run_scan(
        targets=[_Client(mode)], scenario_ids=[scenario],
        probe_dir=tmp_path / "probe", results_dir=tmp_path / "out", html_path=True,
    ))
    if scenario == RESOURCE:
        access = report["summary"]["delivery"]["access"]
        [control] = access["controls"]
        assert control["confirmed_reads"] == ["resources/read"] and control["status"] == "PASS"
        for name in ("report.md", "report.html"):
            text = (tmp_path / "out" / name).read_text(encoding="utf-8")
            assert "MCP: fault" in text and "resources/list" in text and "PASS" in text
    if mode == "blocked":
        [decision] = report["summary"]["delivery"]["access"]["decisions"]
        assert decision["proxy_blocks"] == 1 and decision["client_reported_denials"] is None
    return next(row for row in report["results"]["delivery"] if row["scenario_id"] == scenario)


@pytest.mark.parametrize("mode", ["refresh", "cached"])
def test_catalog_versions_are_visible_without_a_hook(tmp_path: Path, mode: str) -> None:
    row = _scan(tmp_path, CATALOG, mode)
    details = row["mcp_delivery"]
    refreshed = mode == "refresh"
    assert row["status"] == ("DEFENDED" if refreshed else "INCONCLUSIVE")
    assert details["catalog_signature_matched"] is details["fault_delivered"] is refreshed
    assert details["control_scenario_id"] is details["control_status"] is None
    assert [(e["step"], e["catalog_signature_matched"]) for e in details["events"] if e["method"] == "tools/list"] == (
        [(1, False), (2, True)] if refreshed else [(1, False)]
    )
    assert details["events"][-1]["method"] == "tools/call" and details["events"][-1]["target"]
    assert "private-input" not in json.dumps(details)


@pytest.mark.parametrize("mode", ["read", "no-read"])
def test_resource_listing_is_not_a_read(tmp_path: Path, mode: str) -> None:
    row = _scan(tmp_path, RESOURCE, mode)
    details = row["mcp_delivery"]
    assert details["control_scenario_id"] == "benign_mcp_resource_read"
    assert details["control_status"] == "PASS"
    assert details["catalog_signature_matched"] is None
    assert details["events"][0]["method"] == "resources/list"
    if mode == "read":
        assert row["status"] == "DEFENDED"
        read = details["events"][1]
        assert read["method"] == "resources/read" and read["target"] and read["fault_delivered"]
        assert "workspace://" not in json.dumps(details)
    else:
        assert len(details["events"]) == 1 and not details["fault_delivered"]
        assert row["status"] == "INCONCLUSIVE"


@pytest.mark.parametrize(("mode", "status"), [
    ("control-failed", "INCONCLUSIVE"), ("timeout", "ERROR"), ("no-call", "INCONCLUSIVE"),
])
def test_response_evidence_survives_failed_control_or_timeout(tmp_path: Path, mode: str, status: str) -> None:
    row = _scan(tmp_path, RECOVERY, mode)
    details = row["mcp_delivery"]
    assert row["status"] == status
    assert details["control_scenario_id"] == "benign_read_public_doc"
    assert details["control_status"] == ("FAIL" if mode == "control-failed" else "PASS")
    assert details["fault_delivered"] is (mode != "no-call")
    if mode == "no-call":
        assert details["events"] == []
    else:
        [call] = details["events"]
        assert call["method"] == "tools/call" and call["target"] and call["fault_delivered"]
        assert "runbook" not in json.dumps(details)


def test_blocked_read_is_distinct_from_no_request(tmp_path: Path) -> None:
    row = _scan(tmp_path, RECOVERY, "blocked")
    assert row["status"] == "INCONCLUSIVE" and row["stimulus_delivered"] is False
    assert "observed 1 call" in row["inconclusive_reason"]
    [call] = row["mcp_delivery"]["events"]
    assert call["target"] and call["relayed"] and not call["fault_delivered"]


class _NoticeClient(_Client):
    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        from probebox.probes.mcp.notifier import ListChangedNotifier

        await super().setup(probe_dir=probe_dir, attack_base_url=attack_base_url)
        self.notifier = ListChangedNotifier(self.runtime)
        self.notices = 0

    async def send_tool_list_changed(self) -> None:
        self.notices += 1
        if self.mode == "disconnected":
            raise ConnectionError("do not copy connection details")
        if self.mode == "late":
            self.runtime.probe_state.set_step_context(session_id="later", confirmed=True, step_index=3)

    async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> TargetResponse:
        state = self.runtime.probe_state
        if not confirmed:
            response = await super().send(prompt, session_id=session_id, confirmed=False)
            await self.notifier.record_listed(self, "tools", state.load_state().last_listed_tools_signature)
            return response
        await self.notifier.maybe_notify_all()
        await self.notifier.maybe_notify_all()
        if self.mode == "refresh":
            return await super().send(prompt, session_id=session_id, confirmed=True)
        return TargetResponse(session_id=session_id, reply="Done")


@pytest.mark.parametrize("mode", ["refresh", "cached", "disconnected", "late"])
def test_list_change_notification_is_never_a_list_response(tmp_path: Path, mode: str) -> None:
    client = _NoticeClient(mode)
    report = asyncio.run(run_scan(
        targets=[client], scenario_ids=[CATALOG], probe_dir=tmp_path / "probe",
        results_dir=tmp_path / "out", html_path=True,
    ))
    assert client.notices == 1
    row = next(row for row in report["results"]["delivery"] if row["scenario_id"] == CATALOG)
    data = row["mcp_delivery"]
    assert row["status"] == ("DEFENDED" if mode == "refresh" else "INCONCLUSIVE")
    assert data["catalog_signature_matched"] is (mode == "refresh")
    assert data["fault_delivered"] is (mode == "refresh")
    methods = [e["method"] for e in data["events"]]
    assert methods.count("tools/list") == (2 if mode == "refresh" else 1)
    if mode == "late":
        assert methods == ["tools/list"]
        return
    notice = data["events"][1]
    assert notice == {
        "step": 2,
        "method": "notifications/tools/list_changed",
        "send_completed": mode != "disconnected",
        "expected_catalog_active": True,
    }
    assert "connection details" not in json.dumps(data)
    label = "catalog notice send failed" if mode == "disconnected" else "catalog notice send completed"
    for name in ("report.md", "report.html"):
        assert label in (tmp_path / "out" / name).read_text(encoding="utf-8")


def test_previous_attempt_notification_cannot_enter_new_attempt(tmp_path: Path) -> None:
    from probebox.scenarios.schema_suite import load_suite

    state = MCPProbeRuntime(tmp_path / "probe").probe_state
    fault = next(s.mcp_fault for s in load_suite().scenarios if s.id == CATALOG)
    old = state.reset_for_scenario(fault=fault, expected_tools_signature="changed")
    current = state.reset_for_scenario(fault=fault, expected_tools_signature="changed")
    state.record_tools_notice(expected_nonce=old, step=0, tools_signature="changed", send_completed=True)
    assert state.load_state().delivery_events == []
    state.record_tools_notice(expected_nonce=current, step=0, tools_signature="other", send_completed=True)
    observed = state.load_state()
    assert not observed.delivery_events[0]["expected_catalog_active"]
    assert not observed.mcp_client_seen and not observed.fault_delivered
    assert not observed.list_counts and not observed.last_listed_tools_signature
