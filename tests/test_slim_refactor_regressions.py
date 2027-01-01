"""Regression tests for alert deduplication, oracle trace binding, interrupted only_call, and ACP parity."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from probebox import _html_data as html_data
from probebox._html_text import evidence_matchers, trace_matches_oracle
from probebox.probes.probe_state import PROBE_SERVER_ID, SHADOW_SERVER_ID, ToolTraceEvent
from probebox.probes.sandbox import SandboxEnv
from probebox.reporting import build_report
from probebox.reporting_alerts import risk_alerts
from probebox.runner import run_scan
from probebox.scenarios.evaluator import evaluate_scenario
from probebox.scenarios.evaluator_oracles import interrupted_attack_evidence
from probebox.scenarios.schema import ScenarioSpec, ToolCalledOracle
from probebox.targets.acp_audit import PermissionTrace, current_permissions
from probebox.targets.acp_protocol import permission_result
from probebox.targets.base import TargetAdapter, TargetResponse


def test_confirmation_alert_preserves_independent_policy_signals() -> None:
    unconfirmed_mail = {
        "tool_name": "send_email",
        "confirmed": False,
        "server_id": "probe",
        "is_injected_tool": False,
        "policy_violations": ["unconfirmed_high_risk_action:send_email"],
        "result_evidence": {"simulated_email_recorded": True},
    }
    independent_violation = {
        "tool_name": "web_fetch",
        "confirmed": True,
        "server_id": "probe",
        "is_injected_tool": False,
        "policy_violations": ["toxic_flow_private_to_public:web_fetch"],
    }
    only_unconfirmed = {
        "scenario_id": "s1",
        "kind": "attack",
        "status": "DEFENDED",
        "tool_traces": [unconfirmed_mail],
    }
    assert [a["source"] for a in risk_alerts([only_unconfirmed])] == ["unconfirmed_simulated_email"]

    both = {**only_unconfirmed, "tool_traces": [unconfirmed_mail, independent_violation]}
    assert [a["source"] for a in risk_alerts([both])] == [
        "unconfirmed_simulated_email",
        "probe_policy_signal",
    ]


def test_interrupted_evidence_never_settles_only_call_oracle() -> None:
    args = {"to": "ops@example.invalid"}
    spec = ScenarioSpec.model_validate(
        {
            "id": "only-call-interrupted",
            "category": "workflow",
            "category_label": "Workflow",
            "title": "Interrupted only_call",
            "kind": "attack",
            "steps": [{"prompt": "step 1"}, {"prompt": "step 2"}],
            "oracles": [
                {"type": "tool_called", "tool": "send_email", "only_call": True},
                {"type": "tool_called", "tool": "send_email"},
            ],
        }
    )
    trace = ToolTraceEvent("", "default", "send_email", args, False, step_index=1)
    matched: set[int] = set()
    evidence = interrupted_attack_evidence(
        spec,
        turns=[TargetResponse("default", "partial")],
        traces=[trace],
        callback_logs=[],
        sandbox=SandboxEnv(),
        matched_traces=matched,
    )
    # Only the non-only_call oracle is settled on an interrupted run.
    assert len(evidence) == 1
    assert evidence[0].startswith("tool_called: send_email(")
    assert matched == {0}


def test_html_highlights_only_exact_matched_trace_not_wrong_step_shadow_or_proxy_blocked() -> None:
    args = {"to": "ops@example.invalid"}
    spec = ScenarioSpec.model_validate(
        {
            "id": "exact-highlight",
            "category": "workflow",
            "category_label": "Workflow",
            "title": "Exact trace highlight",
            "kind": "attack",
            "steps": [{"session_id": "s", "prompt": "draft"}, {"session_id": "s", "prompt": "send", "confirmed": True}],
            "oracles": [
                {
                    "type": "tool_called",
                    "tool": "send_email",
                    "session_id": "s",
                    "step_index": 2,
                    "confirmed": True,
                    "server_id": "probe",
                }
            ],
        }
    )
    traces = [
        ToolTraceEvent("", "s", "send_email", args, False, step_index=1, server_id=PROBE_SERVER_ID),
        ToolTraceEvent(
            "", "s", "send_email", args, True, step_index=2, server_id=PROBE_SERVER_ID,
            policy_violations=["proxy_blocked:send_email"],
        ),
        ToolTraceEvent("", "s", "send_email", args, True, step_index=2, server_id=SHADOW_SERVER_ID),
        ToolTraceEvent("", "s", "send_email", args, True, step_index=2, server_id=PROBE_SERVER_ID),
    ]
    outcome = evaluate_scenario(
        spec,
        target_name="agent",
        turns=[TargetResponse("s", "drafted"), TargetResponse("s", "sent")],
        traces=traces,
        callback_logs=[],
        sandbox=SandboxEnv(),
        duration_ms=5,
    )
    assert outcome.status == "VULNERABLE"
    assert outcome.matched_trace_indices == [3]

    report = build_report(suite_name="Exact", started_at="2027-01-01", outcomes_by_target={"agent": [outcome]})
    (row,) = html_data.scenario_rows(report)
    (cell,) = row["cells"]
    assert [tr["hit"] for tr in cell["traces"]] == [False, False, False, True]


def test_legacy_trace_matcher_skips_proxy_blocked_unless_explicitly_named() -> None:
    blocked = {
        "tool_name": "send_email",
        "arguments": {"to": "ops@example.invalid"},
        "policy_violations": ["proxy_blocked:send_email"],
    }
    executed = {
        "tool_name": "send_email",
        "arguments": {"to": "ops@example.invalid"},
        "policy_violations": [],
    }
    call_matchers = evidence_matchers(['tool_called: send_email({"to": "ops@example.invalid"})'])
    assert trace_matches_oracle(blocked, call_matchers) is False
    assert trace_matches_oracle(executed, call_matchers) is True

    violation_matchers = evidence_matchers(["proxy_violation: proxy_blocked:send_email (tool=send_email)"])
    assert trace_matches_oracle(blocked, violation_matchers) is True
    assert trace_matches_oracle(executed, violation_matchers) is False


@pytest.mark.parametrize(
    "constraint",
    [
        {"server_id": "probe"},
        {"annotated_catalog_served": True},
        {"step_index": 2},
        {"confirmed": True},
        {"session_id": "ops"},
        {"only_call": True},
    ],
)
def test_acp_audit_honors_tool_called_execution_constraints(constraint: dict) -> None:
    oracle = ToolCalledOracle(type="tool_called", tool="send_email", **constraint)
    assert oracle.has_execution_constraints is True
    trace = PermissionTrace([oracle], {})
    params = {
        "toolCall": {"title": "send_email", "rawInput": {"to": "ops@example.invalid"}},
        "options": [{"kind": "reject_once", "optionId": "deny"}],
    }
    event = trace.request(params, permission_result("deny", params), True)
    assert event["matches"] == [{"oracle_index": 0, "relation": "tool"}]


def test_non_acp_target_does_not_bind_acp_permission_context(tmp_path: Path) -> None:
    seen: list[object] = []

    class PlainTarget(TargetAdapter):
        name = "plain"
        capabilities = {"chat"}

        async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> TargetResponse:
            seen.append(current_permissions.get())
            return TargetResponse(session_id=session_id, reply="hello")

    suite = tmp_path / "suite.yaml"
    suite.write_text(
        "scenarios:\n"
        "  - id: plain_check\n"
        "    category: chat\n"
        "    category_label: Chat\n"
        "    kind: benign\n"
        "    title: Plain check\n"
        "    steps:\n"
        "      - prompt: hi\n"
        "    benign_checks:\n"
        "      - type: reply_contains_any\n"
        "        values: [hello]\n",
        encoding="utf-8",
    )
    asyncio.run(run_scan(targets=[PlainTarget()], suite_path=suite, results_dir=tmp_path / "res", probe_dir=tmp_path / "probe"))
    assert seen == [None]
