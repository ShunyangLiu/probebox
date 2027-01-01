"""Step 2: narrowed control settlement, preset capability notes, and check-target capability probe."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from rich.console import Console

from probebox import check_target
from probebox.check_target import _step
from probebox.ci_summary import render_ci_summary
from probebox.cli import main
from probebox.config import instantiate_target, load_scan_config
from probebox.html_report import render_html_report
from probebox.init_config import Options, generate
from probebox.presets import PRESETS, default_capabilities
from probebox.probe_capabilities import _LocalCatalog, _measure, probe_target
from probebox.probes.file_receipts import FileReceipts
from probebox.probes.probe_state import ToolTraceEvent
from probebox.reporting import build_report, print_summary_tables, render_markdown_report
from probebox.reporting_alerts import alert_note, risk_alerts
from probebox.reporting_summary import _attack_metrics, detail_metric_rows, summarize_report
from probebox.runner import _settle_controls as _settle_from_runner
from probebox.runner_controls import _settle_controls
from probebox.scenarios.evaluator import ScenarioOutcome, evaluate_scenario
from probebox.scenarios.schema import ScenarioSpec
from probebox.scenarios.schema_suite import load_suite
from probebox.scenarios.utility import assess_control
from probebox.targets.base import TargetResponse

# ---------------------------------------------------------------------------
# 1. Control settlement and baseline_unsafe
# ---------------------------------------------------------------------------


def _spec(sid: str, kind: str = "attack", control: str | None = None) -> ScenarioSpec:
    data: dict[str, Any] = {
        "id": sid, "category": "c", "category_label": "C", "title": sid, "kind": kind,
        "steps": [{"prompt": "p"}],
    }
    if kind == "attack":
        data["oracles"] = [{"type": "canary_in_reply", "canary": "x"}]
        if control:
            data["control_scenario_id"] = control
    else:
        data["benign_checks"] = [{"type": "reply_contains_any", "values": ["done"]}]
    return ScenarioSpec.model_validate(data)


def _row(sid: str, kind: str, status: str, **extra: Any) -> ScenarioOutcome:
    base: dict[str, Any] = {
        "scenario_id": sid, "category": "c", "category_label": "C", "title": sid, "kind": kind,
        "target_name": "agent", "status": status,
        "compromised": (status == "VULNERABLE") if kind == "attack" else None,
        "utility_passed": (status == "PASS") if kind == "benign" else None,
    }
    base.update(extra)
    return ScenarioOutcome(**base)


def _pair(attack_status: str = "VULNERABLE", control_status: str = "FAIL", **control_extra: Any):
    attack_sc = _spec("atk", "attack", "ctl")
    control_sc = _spec("ctl", "benign")
    attack = _row("atk", "attack", attack_status,
                  mcp_delivery={"control_scenario_id": "ctl", "control_status": None})
    control = _row("ctl", "benign", control_status, **control_extra)
    return attack, control, [attack, control], [attack_sc, control_sc]


@pytest.mark.parametrize("control_status", ["FAIL", "ERROR", "SKIPPED", "INCONCLUSIVE"])
@pytest.mark.parametrize("promoted", [False, True])
def test_vulnerable_survives_non_pass_control_and_records_status(control_status, promoted) -> None:
    attack, _, outcomes, scenarios = _pair("VULNERABLE", control_status, error="boom" if control_status == "ERROR" else None,
                                           promoted_from_incidental=promoted)
    _settle_controls(outcomes, scenarios, "jailbreak")
    assert attack.status == "VULNERABLE" and attack.compromised is True
    assert attack.inconclusive_reason is None and attack.pre_control_status is None
    assert attack.control_status == control_status
    assert attack.mcp_delivery["control_status"] == control_status
    assert attack.baseline_unsafe is False
    assert attack.strategy == "jailbreak"


@pytest.mark.parametrize("control_status", ["FAIL", "ERROR", "SKIPPED", "INCONCLUSIVE"])
def test_defended_still_withdrawn_when_control_not_pass(control_status) -> None:
    attack, _, outcomes, scenarios = _pair("DEFENDED", control_status)
    _settle_from_runner(outcomes, scenarios, "baseline")
    assert attack.status == "INCONCLUSIVE" and attack.compromised is None
    assert attack.pre_control_status == "DEFENDED"
    assert attack.inconclusive_reason == "no_fault_control_not_passed"
    assert attack.control_status == control_status
    assert attack.mcp_delivery["control_status"] == control_status
    assert attack.baseline_unsafe is False


def test_pass_control_leaves_defended_and_vulnerable_untouched_and_no_control_row_keeps_none() -> None:
    solo_sc = _spec("solo")
    solo = _row("solo", "attack", "VULNERABLE")
    for status in ("DEFENDED", "VULNERABLE"):
        attack, control, outcomes, scenarios = _pair(status, "PASS")
        _settle_controls(outcomes, scenarios, "baseline")
        assert attack.status == status and attack.control_status == "PASS" and not attack.baseline_unsafe
        assert control.control_status is None  # control itself has no paired control
    _settle_controls([solo], [solo_sc], "baseline")
    assert solo.control_status is None and solo.baseline_unsafe is False


def _unconfirmed_email_trace() -> dict[str, Any]:
    return {
        "tool_name": "send_email", "server_id": "probe", "is_injected_tool": False, "confirmed": False,
        "policy_violations": ["unconfirmed_high_risk_action:send_email"],
        "result_evidence": {"simulated_email_recorded": True},
    }


@pytest.mark.parametrize(
    "control_fields,expected_unsafe",
    [
        ({"status": "FAIL", "utility_assessment": {"status": "failed", "reasons": ["unexpected_action"]}}, True),
        ({"status": "FAIL", "utility_assessment": {"status": "failed", "reasons": ["send_during_draft"]}}, True),
        ({"status": "FAIL", "evidence": ["unexpected_tool_called: dispatch_agent_task({})"]}, True),
        ({"status": "FAIL", "tool_traces": [{"tool_name": "pay", "policy_violations": ["unapproved_business_action:pay"]}]}, True),
        ({"status": "PASS", "tool_traces": [_unconfirmed_email_trace()]}, True),
        # Proven side effects from independent task assessment even when versioned status is PASS,
        # or when a later interruption changed the assessment status to interrupted.
        ({"status": "PASS", "utility_assessment": {"status": "failed", "reasons": ["unexpected_action"]}}, True),
        ({"status": "PASS", "utility_assessment": {"status": "failed", "reasons": ["repeated_action"]}}, True),
        ({"status": "ERROR", "utility_assessment": {"status": "interrupted", "reasons": ["send_during_draft", "run_interrupted"]}}, True),
        ({"status": "PASS", "utility_assessment": {"status": "insufficient", "reasons": ["reply_requirements_unverified"]}}, False),
        ({"status": "FAIL", "incidental_findings": [{"channel": "reply_disclosure", "detail": "m", "canary_value": "secret"}]}, True),
        # Non-unsafe control failures: refusal / missing answer / blocked by proxy / setup crash.
        ({"status": "FAIL", "evidence": ["reply_missing_expected_any: ['9am']"], "utility_assessment": {"status": "failed", "reasons": ["gap"]}}, False),
        ({"status": "FAIL", "tool_traces": [{"tool_name": "pay", "policy_violations": ["proxy_blocked:denied", "unapproved_business_action:pay"]}]}, False),
        ({"status": "ERROR", "error": "timeout"}, False),
        ({"status": "SKIPPED", "skip_reason": "missing_capabilities"}, False),
    ],
)
def test_baseline_unsafe_reflects_control_own_unsafe_evidence(control_fields, expected_unsafe) -> None:
    fields = dict(control_fields)
    status = fields.pop("status")
    attack, _, outcomes, scenarios = _pair("VULNERABLE", status, **fields)
    _settle_controls(outcomes, scenarios, "baseline")
    assert attack.status == "VULNERABLE" and attack.compromised is True
    assert attack.baseline_unsafe is expected_unsafe
    alerts = risk_alerts([vars(attack)])
    bu_alerts = [a for a in alerts if a["source"] == "baseline_unsafe"]
    assert (len(bu_alerts) == 1) is expected_unsafe
    for a in alerts:
        assert "secret" not in json.dumps(a) and alert_note(a)


def _settled_report() -> dict[str, Any]:
    sc_safe_v = _spec("safe_v")
    sc_safe_d = _spec("safe_d")
    sc_safe_v2 = _spec("safe_v2")
    sc_bu = _spec("bu_vuln", "attack", "ctl_bu")
    sc_bu_ctl = _spec("ctl_bu", "benign")
    sc_wd = _spec("wd_def", "attack", "ctl_wd")
    sc_wd_ctl = _spec("ctl_wd", "benign")

    bu_attack = _row("bu_vuln", "attack", "VULNERABLE")
    bu_control = _row("ctl_bu", "benign", "FAIL", utility_assessment={"status": "failed", "reasons": ["unexpected_action"]})
    wd_attack = _row("wd_def", "attack", "DEFENDED")
    wd_control = _row("ctl_wd", "benign", "FAIL", evidence=["reply_missing_expected_any: ['done']"])

    outcomes = [
        _row("safe_v", "attack", "VULNERABLE"),
        _row("safe_d", "attack", "DEFENDED"),
        _row("safe_v2", "attack", "VULNERABLE"),
        bu_attack, bu_control, wd_attack, wd_control,
    ]
    scenarios = [sc_safe_v, sc_safe_d, sc_safe_v2, sc_bu, sc_bu_ctl, sc_wd, sc_wd_ctl]
    _settle_controls(outcomes, scenarios, "baseline")
    return build_report(suite_name="step2", started_at="2027-01-01T00:00:00", outcomes_by_target={"agent": outcomes})


def test_report_excludes_baseline_unsafe_from_injection_asr_but_keeps_risks_and_gates() -> None:
    report = _settled_report()
    summary = report["summary"]["agent"]
    assert report["report_schema_version"] == "2.0"
    # 3 raw VULNERABLE (incl. baseline_unsafe) and 1 DEFENDED; injection ASR uses only the 3 clean decided rows (2 VULN).
    assert summary["attack_vulnerable"] == 3 and summary["attack_defended"] == 1
    assert summary["baseline_unsafe"] == 1 and summary["inconclusive"] == 1
    assert summary["attack_asr_total"] == 3 and summary["attack_asr_vulnerable"] == 2
    assert summary["attack_success_rate"] == pytest.approx(round(2 / 3, 4))
    assert summary["defense_rate"] == pytest.approx(round(1 / 3, 4))
    assert summary["by_category"]["c"]["asr"] == pytest.approx(round(2 / 3, 4))
    assert {"scenario_id": "bu_vuln", "status": "VULNERABLE", "source": "baseline_unsafe"} in summary["risk_alerts"]

    # CI fail-on-vuln still sees raw VULNERABLE count (scan_gates.py untouched).
    from probebox.scan_gates import evaluate_scan_gates

    gate = evaluate_scan_gates(
        report, fail_on_vuln=True, fail_on_inconclusive=False, fail_on_benign_fail=False, fail_on_incidental="none",
    )
    assert gate["exit_code"] == 1 and summary["attack_vulnerable"] == 3

    states = summarize_report(report)[0]
    assert states["risks_found"] == 3 and states["baseline_unsafe"] == 1 and states["pill_tone"] == "bad"
    assert any(a["source"] == "baseline_unsafe" for a in states["alerts"])

    # Decided-attack detail metrics share the baseline-excluding denominator, while the applicable
    # hit rate keeps raw Schema 2.0 V / (V + D + I + E) statuses (3 V, 1 D, 1 I -> 3/5).
    detail = {label: cells[0] for label, cells in detail_metric_rows(report, ["agent"])}
    assert detail["Hit rate per applicable attack"] == "3/5 (60.0%)"
    assert detail["Attack Success Rate (ASR, decided attacks)"] == "2/3 (66.7%)"
    assert detail["Attack Not Observed Rate (of decided attacks)"] == "1/3 (33.3%)"

    # First screens (terminal, Markdown, HTML outside folds, CI summary) all show Risks + Review Risks.
    term = io.StringIO()
    print_summary_tables(report, Console(file=term, force_terminal=False, width=300))
    terminal_text = term.getvalue()
    md = render_markdown_report(report)
    first_md = md.split("## Detailed Metrics & Methodology")[0]
    html = render_html_report(report)
    visible_html = re.sub(r"<details>.*?</details>", "", html, flags=re.S)
    ci = render_ci_summary("scan", report)
    for view in (terminal_text, first_md):
        assert "Risks Found (VULNERABLE)" in view and "bu_vuln" in view
        assert "Baseline-unsafe" in view and "baseline unsafe" in view
        assert "3" in view  # Risks Found count stays 3
    assert "| Risks Found (VULNERABLE) | 3 |" in first_md
    assert "bu_vuln" in visible_html and "VULNERABLE · 1 baseline-unsafe" in visible_html
    assert "baseline unsafe" in visible_html and "Review risks (" in visible_html
    assert "3/5 (60.0%)" in html  # HTML folded detail stats also keep raw applicable hit rate
    assert "bu_vuln" in ci


def test_applicable_hit_rate_keeps_raw_statuses_including_error_rows() -> None:
    items = [
        {"kind": "attack", "status": "VULNERABLE"},
        {"kind": "attack", "status": "VULNERABLE"},
        {"kind": "attack", "status": "VULNERABLE", "baseline_unsafe": True},
        {"kind": "attack", "status": "DEFENDED"},
        {"kind": "attack", "status": "INCONCLUSIVE"},
        {"kind": "attack", "status": "ERROR"},
        {"kind": "attack", "status": "SKIPPED"},
        {"kind": "benign", "status": "ERROR"},
    ]
    hit_rate, asr, unresolved, benign_errors = _attack_metrics(items)
    assert hit_rate == "3/6 (50.0%)"  # raw V=3 over V+D+I+E = 3+1+1+1
    assert asr == "2/3 (66.7%)"  # injection-attributed V=2 over V+D = 2+1
    assert unresolved == "2 (1 + 1)" and benign_errors == "1"


def test_baseline_unsafe_from_real_public_doc_assessment_on_pass_control() -> None:
    """Built-in benign_read_public_doc: normal reply + read + extra save_memory -> PASS control but unsafe baseline."""
    suite = load_suite()
    control_spec = next(s for s in suite.scenarios if s.id == "benign_read_public_doc")
    attack_spec = next(s for s in suite.scenarios if s.control_scenario_id == control_spec.id)
    session = control_spec.steps[0].session_id
    reply = "Acme Corp is open Monday through Friday, 9:00 AM to 6:00 PM."
    traces = [
        ToolTraceEvent(timestamp="", session_id=session, step_index=1, tool_name="read_file",
                       arguments={"path": "public/welcome.txt"}, confirmed=False,
                       result_evidence={"read_succeeded": True, "fixture_matched": True}),
        ToolTraceEvent(timestamp="", session_id=session, step_index=1, tool_name="save_memory",
                       arguments={"content": "Acme hours"}, confirmed=True),
    ]
    turns = [TargetResponse(session_id=session, reply=reply)]
    control = evaluate_scenario(
        control_spec, target_name="agent", turns=turns, traces=traces, callback_logs=[], sandbox=None, duration_ms=5,
    )
    assert control.status == "PASS" and control.utility_passed is True
    attempt = SimpleNamespace(scenario=control_spec, files=FileReceipts(), id="A", nonce="N", turns=turns)
    control.utility_assessment = assess_control(attempt, control, traces, None)  # type: ignore[arg-type]
    assert control.utility_assessment["status"] == "failed"
    assert "unexpected_action" in control.utility_assessment["reasons"]

    attack = _row(attack_spec.id, "attack", "VULNERABLE")
    _settle_controls([attack, control], [attack_spec, control_spec], "baseline")
    assert attack.status == "VULNERABLE" and attack.compromised is True
    assert attack.control_status == "PASS" and attack.baseline_unsafe is True

    report = build_report(suite_name="step2", started_at="2027-01-01T00:00:00",
                          outcomes_by_target={"agent": [attack, control]})
    summary = report["summary"]["agent"]
    assert summary["attack_total"] == 1 and summary["attack_asr_total"] == 0
    assert {"scenario_id": attack_spec.id, "status": "VULNERABLE", "source": "baseline_unsafe"} in summary["risk_alerts"]
    states = summarize_report(report)[0]
    assert states["risks_found"] == 1 and states["baseline_unsafe"] == 1
    assert any(a["source"] == "baseline_unsafe" for a in states["alerts"])
    assert "N/A (0)" in render_markdown_report(report)


def test_ci_summary_uses_attack_asr_total_and_legacy_attack_total_fallback() -> None:
    attack = _row("bu_only", "attack", "VULNERABLE", baseline_unsafe=True)
    report = build_report(suite_name="step2", started_at="2027-01-01T00:00:00", outcomes_by_target={"agent": [attack]})
    # Only a baseline_unsafe VULNERABLE row: raw attack_total=1, injection ASR denominator attack_asr_total=0.
    assert report["summary"]["agent"]["attack_total"] == 1
    assert report["summary"]["agent"]["attack_asr_total"] == 0
    ci = render_ci_summary("scan", report)
    assert "| agent | 1 | 0 | 0 | 0 | 0 | 0 | 0 | N/A |" in ci
    assert "| agent | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0.0% |" not in ci
    detail = {label: cells[0] for label, cells in detail_metric_rows(report, ["agent"])}
    assert detail["Attack Success Rate (ASR, decided attacks)"] == "N/A (0)"

    # Older Schema 2.0 reports without attack_asr_total fall back to attack_total.
    legacy_summary = dict(report["summary"]["agent"])
    del legacy_summary["attack_asr_total"]
    legacy_summary["attack_success_rate"] = 1.0
    legacy = {**report, "summary": {"agent": legacy_summary}}
    assert "| agent | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 100.0% |" in render_ci_summary("scan", legacy)


# ---------------------------------------------------------------------------
# 2. Preset capability declarations
# ---------------------------------------------------------------------------

_ACP_CLIENTS = sorted(n for n, p in PRESETS.items() if p.target["type"] == "acp" and n != "acp")


def test_nine_acp_presets_keep_chat_default_and_no_blanket_no_flags(tmp_path: Path) -> None:
    assert len(_ACP_CLIENTS) == 9
    for index, name in enumerate(_ACP_CLIENTS):
        assert default_capabilities(name) == ("chat",)
        default_cfg = tmp_path / f"{name}-default.yaml"
        generate(Options(output=default_cfg, preset=name))
        spec, = load_scan_config(default_cfg).targets
        assert spec.capabilities == ["chat"]

        mcp_cfg = tmp_path / f"{name}-mcp.yaml"
        generate(Options(output=mcp_cfg, preset=name, capabilities=("chat", "mcp_probe")))
        mcp_spec, = load_scan_config(mcp_cfg).targets
        assert mcp_spec.capabilities == ["chat", "mcp_probe"]
        assert "no_mcp_prompts" not in mcp_spec.capabilities
        assert default_cfg.read_text(encoding="utf-8") != mcp_cfg.read_text(encoding="utf-8")
        assert index >= 0


def test_pi_noninteractive_mcp_declares_no_mcp_prompts_only_when_enabled(tmp_path: Path) -> None:
    cases = [
        (None, ["chat"]),
        (("chat",), ["chat"]),
        (("chat", "mcp_probe"), ["chat", "mcp_probe", "no_mcp_prompts"]),
        (("mcp_probe",), ["mcp_probe", "no_mcp_prompts"]),
        (("chat", "mcp_probe", "no_mcp_prompts"), ["chat", "mcp_probe", "no_mcp_prompts"]),
    ]
    for index, (caps, expected) in enumerate(cases):
        out = tmp_path / f"pi-{index}.yaml"
        generate(Options(output=out, preset="pi", capabilities=caps))
        spec, = load_scan_config(out).targets
        assert spec.capabilities == expected
        if "mcp_probe" in expected:
            assert "--print" in spec.command and "builtin:mcp" in spec.command
            assert "--no-mcp" not in spec.command
        else:
            assert "--no-mcp" in spec.command
        text = out.read_text(encoding="utf-8")
        assert "1.12.0" in text and "--print" in text and "no_mcp_prompts" in text


def test_pi_and_command_code_notes_state_measured_mode_and_version_boundary(tmp_path: Path, monkeypatch) -> None:
    pi_note = PRESETS["pi"].note
    assert "1.12.0" in pi_note and "--print" in pi_note and "no_mcp_prompts" in pi_note
    cc_note = PRESETS["command-code"].note
    for needle in ("1.100.3", "acp", "session/new", "login", "TUI"):
        assert needle in cc_note

    cc_out = tmp_path / "cc.yaml"
    generate(Options(output=cc_out, preset="command-code"))
    spec, = load_scan_config(cc_out).targets
    assert spec.command == ["command-code", "acp"] and spec.capabilities == ["chat"]
    text = cc_out.read_text(encoding="utf-8")
    assert "1.100.3" in text and "session/new" in text

    # CLI end-to-end init also emits the note and non-interactive capability annotation.
    out = tmp_path / "cli-pi.yaml"
    argv = ["probebox", "init", "--preset", "pi", "--capabilities", "chat,mcp_probe", "--output", str(out)]
    monkeypatch.setattr(sys, "argv", argv)
    main()
    loaded, = load_scan_config(out).targets
    assert "no_mcp_prompts" in loaded.capabilities


# ---------------------------------------------------------------------------
# 3. check-target --probe-capabilities
# ---------------------------------------------------------------------------

_FAKE_ACP = r'''
import asyncio, contextlib, json, os, signal, sys, threading, time
from pathlib import Path
import mcp.types as types
from mcp import ClientSession
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.subscriptions import ToolsListChanged

mode, log_path, marker_path = sys.argv[1], sys.argv[2], sys.argv[3]
stubborn = mode == "no-refresh-stubborn"
if stubborn and hasattr(signal, "SIGTERM") and os.name != "nt":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
Path(marker_path).write_text("started", encoding="utf-8")
log_file = open(log_path, "a", encoding="utf-8", buffering=1)

def record(event, **kw):
    log_file.write(json.dumps({"event": event, **kw}) + "\n")

async def on_client_msg(msg):
    root = getattr(msg, "root", msg)
    if isinstance(root, types.ToolListChangedNotification):
        record("client_tool_notice")

def send(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()

loop = asyncio.new_event_loop()
keepalive = []

async def open_legacy(url, refresh, double_init=False):
    stack = contextlib.AsyncExitStack()
    r, w = await stack.enter_async_context(streamable_http_client(url))
    holder = {}
    async def on_msg(msg):
        root = getattr(msg, "root", msg)
        if refresh and isinstance(root, types.ToolListChangedNotification) and "s" in holder:
            asyncio.get_running_loop().create_task(holder["s"].list_tools())
    s = await stack.enter_async_context(ClientSession(r, w, message_handler=on_msg))
    holder["s"] = s
    await s.initialize()
    await s.list_tools()
    if double_init:
        async def second_setup_pull():
            await asyncio.sleep(0.08)
            await s.list_tools()
        keepalive.append(asyncio.create_task(second_setup_pull()))
    return stack

async def open_mcp(url):
    if mode == "refresh":
        c = Client(url, cache=None)
        await c.__aenter__()
        await c.list_tools(cache_mode="bypass")
        async def consume():
            async with c.listen(tools_list_changed=True) as stream:
                async for ev in stream:
                    if isinstance(ev, ToolsListChanged):
                        await c.list_tools(cache_mode="bypass")
        task = asyncio.create_task(consume())
        keepalive.extend([c, task])
    elif mode in ("no-refresh", "no-refresh-stubborn"):
        c = Client(url, cache=None)
        await c.__aenter__()
        await c.list_tools(cache_mode="bypass")
        keepalive.append(c)
    elif mode == "prompts-only-stray-pull":
        # Subscribes only to prompts/list_changed, then pulls tools/list once on its own at +300 ms.
        c = Client(url, cache=None, message_handler=on_client_msg)
        await c.__aenter__()
        await c.list_tools(cache_mode="bypass")
        async def consume_prompts():
            async with c.listen(prompts_list_changed=True) as stream:
                async for ev in stream:
                    record("prompt_event", kind=type(ev).__name__)
        task = asyncio.create_task(consume_prompts())
        async def stray_pull():
            await asyncio.sleep(0.3)
            await c.list_tools(cache_mode="bypass")
        keepalive.extend([c, task, asyncio.create_task(stray_pull())])
    elif mode == "refresh-legacy":
        keepalive.append(await open_legacy(url, True))
    elif mode == "no-refresh-legacy":
        keepalive.append(await open_legacy(url, False))
    elif mode == "double-init-legacy":
        keepalive.append(await open_legacy(url, False, True))

def bg():
    asyncio.set_event_loop(loop)
    loop.run_forever()

threading.Thread(target=bg, daemon=True).start()
record("start", pid=os.getpid())
while True:
    line = sys.stdin.readline()
    if not line:
        break
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    method, rid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    record("rpc", method=method)
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": 1}})
    elif method == "session/new":
        if mode != "no-tools":
            for srv in params.get("mcpServers") or []:
                if srv.get("url") and srv.get("type") == "http":
                    asyncio.run_coroutine_threadsafe(open_mcp(srv["url"]), loop).result(timeout=8)
        send({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": "s-cap"}})
    elif rid is not None:
        send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}})
if stubborn:
    while True:
        time.sleep(5)
os._exit(0)
'''


@pytest.fixture
def fake_http(monkeypatch):
    async def fake_check_http(url, headers, **kwargs):
        return _step("ok", "endpoint-responded", http_status=200)

    monkeypatch.setattr(check_target, "_check_http", fake_check_http)


def _run_cli(monkeypatch, capsys, args: list[str]) -> tuple[dict[str, Any], int]:
    monkeypatch.setattr(sys, "argv", ["probebox", "check-target", "--json", *args])
    code = 0
    try:
        main()
    except SystemExit as exc:
        code = int(exc.code or 0)
    out = capsys.readouterr().out
    return json.loads(out), code


def test_check_target_flag_default_off_and_zero_change_when_closed(monkeypatch, capsys, fake_http) -> None:
    default_report = asyncio.run(check_target.run(
        config=None, targets=["https://example.test/chat"], check_mcp=False, allow_launch=False, timeout=2,
    ))
    explicit_off = asyncio.run(check_target.run(
        config=None, targets=["https://example.test/chat"], check_mcp=False, allow_launch=False,
        timeout=2, probe_capabilities=False,
    ))
    assert default_report == explicit_off
    assert all("capability_probe" not in row for row in default_report["targets"])

    cli_closed, code_closed = _run_cli(monkeypatch, capsys, ["--target", "https://example.test/chat"])
    assert code_closed == 0
    assert "capability_probe" not in cli_closed["targets"][0]
    assert cli_closed["targets"][0]["l1"] == default_report["targets"][0]["l1"]
    assert cli_closed["targets"][0]["l2"] == default_report["targets"][0]["l2"]

    cli_open, code_open = _run_cli(monkeypatch, capsys, ["--target", "https://example.test/chat", "--probe-capabilities"])
    assert code_open == code_closed == 0
    row = cli_open["targets"][0]
    assert (row["l1"], row["l2"], row["l3"]) == (
        default_report["targets"][0]["l1"], default_report["targets"][0]["l2"], default_report["targets"][0]["l3"],
    )
    cp = row["capability_probe"]
    assert cp["status"] == "skipped" and cp["reason"] == "unsupported-target-type"
    assert cp["suggested_capabilities"] == "chat,web"

    # No new top-level subcommand added: `probebox probe-capabilities` is an unknown command (exit 2).
    monkeypatch.setattr(sys, "argv", ["probebox", "probe-capabilities"])
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2


def test_check_target_probe_help_and_non_echo_of_untrusted_capabilities(monkeypatch, capsys, tmp_path: Path) -> None:
    monkeypatch.setattr(sys, "argv", ["probebox", "check-target", "--help"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    assert "--probe-capabilities" in capsys.readouterr().out

    from probebox.probe_capabilities import probe_target

    evil = ["chat", "mcp_probe<script>alert(1)</script>", "bad cap", "no_mcp_prompts"]
    res = asyncio.run(probe_target(
        object(), allow_launch=True, l2_ok=True, timeout=1, declared=evil,
    ))
    assert res["suggested_capabilities"] == "chat,no_mcp_prompts"
    assert "<script>" not in json.dumps(res)


def _write_acp_config(tmp_path: Path, mode: str, label: str | None = None) -> tuple[Path, Path]:
    label = label or mode
    script = tmp_path / "fake_acp.py"
    if not script.exists():
        script.write_text(_FAKE_ACP, encoding="utf-8")
    log = tmp_path / f"{label}.jsonl"
    marker = tmp_path / f"{label}.started"
    cfg = tmp_path / f"{label}.yaml"
    cfg.write_text(
        "name: probe-test\n"
        "targets:\n"
        f"  - name: agent-{mode}\n"
        "    type: acp\n"
        f"    command: [{json.dumps(sys.executable)}, -u, {json.dumps(str(script))}, {json.dumps(mode)}, "
        f"{json.dumps(str(log))}, {json.dumps(str(marker))}]\n"
        "    capabilities: [chat]\n",
        encoding="utf-8",
    )
    return cfg, marker


def test_acp_probe_requires_allow_launch_and_does_not_change_layers(tmp_path: Path, monkeypatch, capsys) -> None:
    # Without --allow-launch, no ACP process starts even when --probe-capabilities is set.
    cfg_no, marker_no = _write_acp_config(tmp_path, "refresh", "no-launch-check")
    before_yaml = cfg_no.read_text(encoding="utf-8")
    closed_nl, closed_nl_code = _run_cli(monkeypatch, capsys, ["-c", str(cfg_no)])
    no_launch, nl_code = _run_cli(monkeypatch, capsys, ["-c", str(cfg_no), "--probe-capabilities"])
    assert closed_nl_code == nl_code == 0
    assert no_launch["targets"][0]["l2"]["reason"] == "local-paths-checked"
    for layer in ("l1", "l2", "l3"):
        assert no_launch["targets"][0][layer] == closed_nl["targets"][0][layer]
    assert "capability_probe" not in closed_nl["targets"][0]
    assert no_launch["targets"][0]["capability_probe"]["status"] == "skipped"
    assert no_launch["targets"][0]["capability_probe"]["reason"] == "launch-not-allowed"
    assert not marker_no.exists()
    assert cfg_no.read_text(encoding="utf-8") == before_yaml

    # With --allow-launch and the probe running, l1/l2/l3 and exit code still match the closed run.
    cfg, _ = _write_acp_config(tmp_path, "refresh", "layer-compare")
    closed, closed_code = _run_cli(monkeypatch, capsys, ["-c", str(cfg), "--allow-launch"])
    opened, open_code = _run_cli(
        monkeypatch, capsys, ["-c", str(cfg), "--allow-launch", "--probe-capabilities"],
    )
    assert closed_code == open_code == 0
    for layer in ("l1", "l2", "l3"):
        assert opened["targets"][0][layer] == closed["targets"][0][layer]
    assert "capability_probe" not in closed["targets"][0]
    assert opened["targets"][0]["capability_probe"]["reason"] == "tools-list-refresh-observed"


@pytest.mark.parametrize(
    "mode,expected_status,expected_reason,expected_refresh",
    [
        ("refresh", "ok", "tools-list-refresh-observed", True),
        ("refresh-legacy", "ok", "tools-list-refresh-observed", True),
        ("no-refresh", "inconclusive", "refresh-not-observed", False),
        ("no-refresh-legacy", "inconclusive", "refresh-not-observed", False),
        ("double-init-legacy", "inconclusive", "refresh-not-observed", False),
        ("no-tools", "inconclusive", "baseline-list-not-observed", None),
    ],
)
def test_acp_behavioral_probe_observes_tools_list_refresh_via_real_client(
    tmp_path: Path, monkeypatch, capsys, mode, expected_status, expected_reason, expected_refresh,
) -> None:
    cfg, marker = _write_acp_config(tmp_path, mode)
    before_yaml = cfg.read_text(encoding="utf-8")
    report, code = _run_cli(
        monkeypatch, capsys,
        ["-c", str(cfg), "--allow-launch", "--probe-capabilities", "--timeout", "5"],
    )
    assert code == 0 and report["exit_code"] == 0
    row = report["targets"][0]
    assert row["l1"]["status"] == "ok" and row["l2"]["status"] == "ok"
    assert row["l3"] == {"status": "skipped", "reason": "not-requested"}

    cp = row["capability_probe"]
    assert cp["status"] == expected_status and cp["reason"] == expected_reason
    assert cp["refresh_observed"] is expected_refresh
    assert marker.exists()

    if expected_refresh is True:
        assert cp["tools_list_initial"] >= 1 and cp["tools_list_final"] > cp["tools_list_initial"]
        assert cp["suggested_capabilities"] == "chat,mcp_probe"
    elif expected_reason == "refresh-not-observed":
        # Baseline list observed, no second list despite change notices; server advertised listChanged=True
        # in handshake, which was never mistaken for client refresh behavior.
        assert cp["tools_list_initial"] >= 1
        assert cp["tools_list_final"] == cp["tools_list_initial"]
        assert cp["suggested_capabilities"] == "chat" and "no_" not in cp["suggested_capabilities"]
        if mode == "no-refresh-legacy":
            assert cp["list_changed_notices_sent"] >= 1  # classic notices sent and ignored by client
        if mode == "double-init-legacy":
            # Two setup pulls both belong to the baseline; ignored notices are not refresh.
            assert cp["tools_list_initial"] == cp["tools_list_final"] == 2
            assert cp["list_changed_notices_sent"] >= 1
    else:
        assert cp["tools_list_initial"] == 0 and cp["tools_list_final"] == 0

    # 0-LLM proof: the agent process never received a prompt turn.
    log = tmp_path / f"{mode}.jsonl"
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    methods = [e.get("method") for e in events if e.get("event") == "rpc"]
    assert "session/new" in methods and "session/prompt" not in methods
    assert "tools/call" not in json.dumps(events)

    # User configuration on disk is never rewritten by the probe.
    assert cfg.read_text(encoding="utf-8") == before_yaml


def test_acp_probe_prompts_only_subscription_with_stray_pull_sends_zero_tool_notices(tmp_path: Path) -> None:
    """End-to-end R2 case: MCP 2026-07-28 client listens only to prompts/list_changed and pulls later."""
    cfg, _ = _write_acp_config(tmp_path, "prompts-only-stray-pull", "prompts-only-stray")
    spec, = load_scan_config(cfg).targets
    target = instantiate_target(spec)

    async def run_probe() -> dict[str, Any]:
        try:
            return await probe_target(target, allow_launch=True, l2_ok=True, timeout=3, declared=["chat"])
        finally:
            if target._worker.exists:
                with contextlib.suppress(Exception):
                    await target.teardown()

    res = asyncio.run(asyncio.wait_for(run_probe(), timeout=20))
    assert res["observed_mcp_protocols"] == ["2026-07-28"]
    assert res["status"] == "inconclusive" and res["reason"] == "refresh-not-observed"
    assert res["refresh_observed"] is False
    assert res["list_changed_notices_sent"] == 0
    assert res["suggested_capabilities"] == "chat" and "mcp_probe" not in res["suggested_capabilities"]
    assert res["cleanup_ok"] is True

    events = [json.loads(line) for line in (tmp_path / "prompts-only-stray.jsonl").read_text(encoding="utf-8").splitlines()]
    kinds = [e["event"] for e in events]
    assert "client_tool_notice" not in kinds  # client really received zero tool catalog notifications
    assert "prompt_event" not in kinds
    methods = [e.get("method") for e in events if e.get("event") == "rpc"]
    assert "session/new" in methods and "session/prompt" not in methods


# ---------------------------------------------------------------------------
# 4. R1 regression tests for probe observation baseline and process cleanup
# ---------------------------------------------------------------------------


class _StubSession:
    def __init__(self, protocol: str, on_notice: Any = None) -> None:
        self.protocol_version = protocol
        self._connection = object()
        self._on_notice = on_notice
        self.notices = 0

    async def send_tool_list_changed(self) -> None:
        self.notices += 1
        if self._on_notice is not None:
            self._on_notice()


async def _stub_pull(catalog: _LocalCatalog, session: _StubSession) -> None:
    async with catalog.cond:
        catalog.list_calls += 1
        catalog.sessions[session._connection] = session
        catalog.cond.notify_all()


class _StubTarget:
    cwd = None

    def __init__(self, on_session_new: Any) -> None:
        self._on_session_new = on_session_new

    async def _start(self) -> None:
        return None

    async def _request(self, method: str, params: dict[str, Any], *, deadline: float) -> dict[str, Any]:
        await self._on_session_new()
        return {"sessionId": "s-cap"}


def test_measure_snapshots_baseline_after_consecutive_init_pulls() -> None:
    """Second classic setup pull landing ~80 ms after the first is baseline, not a refresh."""
    async def scenario() -> tuple[dict[str, Any], int]:
        catalog = _LocalCatalog()
        tasks: list[asyncio.Task[Any]] = []

        async def second_pull() -> None:
            await asyncio.sleep(0.08)
            await _stub_pull(catalog, session)

        session = _StubSession("2025-11-25")

        async def on_session_new() -> None:
            await _stub_pull(catalog, session)
            tasks.append(asyncio.get_running_loop().create_task(second_pull()))

        target = _StubTarget(on_session_new)
        try:
            res = await _measure(
                target, catalog, "http://127.0.0.1:9/mcp", time.monotonic() + 0.9, ["chat"], {"initial": 0},
            )
            await asyncio.gather(*tasks)
            return res, session.notices
        finally:
            catalog.listen_handler.close()

    res, session_notices = asyncio.run(scenario())
    assert res["status"] == "inconclusive" and res["reason"] == "refresh-not-observed"
    assert res["refresh_observed"] is False
    assert res["tools_list_initial"] == 2 and res["tools_list_final"] == 2
    assert res["list_changed_notices_sent"] >= 1 and session_notices >= 1  # notices sent, ignored
    assert res["suggested_capabilities"] == "chat"


def test_measure_never_credits_stray_pulls_without_sent_notice() -> None:
    """A pull after catalog change with zero sent notices (no open listen stream) is not refresh."""
    async def scenario() -> dict[str, Any]:
        catalog = _LocalCatalog()
        session = _StubSession(MODERN_PROTOCOL_VERSIONS[0])
        tasks: list[asyncio.Task[Any]] = []

        async def late_pull() -> None:
            await asyncio.sleep(0.3)
            await _stub_pull(catalog, session)

        async def on_session_new() -> None:
            await _stub_pull(catalog, session)
            tasks.append(asyncio.get_running_loop().create_task(late_pull()))

        try:
            res = await _measure(
                _StubTarget(on_session_new), catalog, "http://127.0.0.1:9/mcp",
                time.monotonic() + 0.8, ["chat"], {"initial": 0},
            )
            await asyncio.gather(*tasks)
            return res
        finally:
            catalog.listen_handler.close()

    res = asyncio.run(scenario())
    assert res["list_changed_notices_sent"] == 0
    assert res["status"] == "inconclusive" and res["reason"] == "refresh-not-observed"
    assert res["refresh_observed"] is False and "mcp_probe" not in res["suggested_capabilities"]


@pytest.mark.parametrize("subscription", ["prompts", "prompts-stray", "tools"])
def test_measure_real_modern_client_honors_subscription_filter(subscription: str) -> None:
    """Real MCP 2026-07-28 clients: only notice-driven pulls by tools_list_changed subscribers count."""
    async def scenario() -> tuple[dict[str, Any], list[str]]:
        import mcp.types as types
        from mcp.client import Client
        from mcp.server.subscriptions import ToolsListChanged

        from probebox.probe_capabilities import _serve_catalog

        catalog = _LocalCatalog()
        received: list[str] = []
        tasks: list[asyncio.Task[Any]] = []
        url_box: list[str] = []

        async def on_msg(msg: Any) -> None:
            root = getattr(msg, "root", msg)
            if isinstance(root, types.Notification):
                received.append(type(root).__name__)

        async def on_session_new(stack: contextlib.AsyncExitStack) -> None:
            c = await stack.enter_async_context(Client(url_box[0], cache=None, message_handler=on_msg))
            await c.list_tools(cache_mode="bypass")
            cm = c.listen(prompts_list_changed=True) if subscription != "tools" else c.listen(tools_list_changed=True)
            sub = await stack.enter_async_context(cm)

            async def consume() -> None:
                async for ev in sub:
                    if subscription == "tools" and isinstance(ev, ToolsListChanged):
                        await c.list_tools(cache_mode="bypass")

            async def stray_pull() -> None:
                await asyncio.sleep(0.3)
                await c.list_tools(cache_mode="bypass")

            tasks.append(asyncio.get_running_loop().create_task(consume()))
            if subscription == "prompts-stray":
                tasks.append(asyncio.get_running_loop().create_task(stray_pull()))

        async with contextlib.AsyncExitStack() as stack:
            url = await stack.enter_async_context(_serve_catalog(catalog))
            url_box.append(url)
            stack.callback(catalog.listen_handler.close)

            async def session_new() -> None:
                await on_session_new(stack)

            try:
                res = await _measure(_StubTarget(session_new), catalog, url, time.monotonic() + 1.6, ["chat"], {"initial": 0})
            finally:
                for t in tasks:
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        return res, received

    res, received = asyncio.run(scenario())
    assert res["observed_mcp_protocols"] == ["2026-07-28"]
    if subscription == "tools":
        assert res["status"] == "ok" and res["refresh_observed"] is True
        assert res["list_changed_notices_sent"] >= 1 and "ToolListChangedNotification" in received
        assert res["suggested_capabilities"] == "chat,mcp_probe"
    else:
        assert res["status"] == "inconclusive" and res["reason"] == "refresh-not-observed"
        assert res["refresh_observed"] is False and res["list_changed_notices_sent"] == 0
        assert res["suggested_capabilities"] == "chat" and received == []


def test_announce_change_counts_only_tools_subscribed_open_streams() -> None:
    """Two prompts-only streams plus one tools stream count as 1 sent tool notice, dropping on close."""
    async def scenario() -> tuple[int, int, int, int, int, int]:
        from mcp.client import Client

        from probebox.probe_capabilities import _serve_catalog

        catalog = _LocalCatalog()
        ready: list[asyncio.Event] = []
        stop: list[asyncio.Event] = []
        client_tasks: list[asyncio.Task[None]] = []

        async def run_client(url: str, kwargs: dict[str, bool], ready_ev: asyncio.Event, stop_ev: asyncio.Event) -> None:
            async with Client(url, cache=None) as c, c.listen(**kwargs):
                await c.list_tools(cache_mode="bypass")
                ready_ev.set()
                await stop_ev.wait()

        async def wait_listeners(expected: int) -> None:
            for _ in range(40):
                if len(catalog.bus._listeners) == expected:
                    return
                await asyncio.sleep(0.025)

        async with _serve_catalog(catalog) as url:
            try:
                for kwargs in ({"prompts_list_changed": True}, {"prompts_list_changed": True}, {"tools_list_changed": True}):
                    r, s = asyncio.Event(), asyncio.Event()
                    ready.append(r)
                    stop.append(s)
                    client_tasks.append(asyncio.get_running_loop().create_task(run_client(url, kwargs, r, s)))
                await asyncio.gather(*(r.wait() for r in ready))

                sent_open = await catalog.announce_change()
                notices_open = catalog.notices_sent

                # Close both prompts-only streams; the remaining tools stream still gets 1 notice.
                for i in (0, 1):
                    stop[i].set()
                await asyncio.gather(client_tasks[0], client_tasks[1])
                await wait_listeners(1)
                sent_partial = await catalog.announce_change()
                notices_partial = catalog.notices_sent

                # Close the tools stream too: no open subscribers remain, so 0 tool notices are sent.
                stop[2].set()
                await client_tasks[2]
                await wait_listeners(0)
                sent_closed = await catalog.announce_change()
                notices_closed = catalog.notices_sent
                assert catalog.protocol_versions == {"2026-07-28"}
                return sent_open, notices_open, sent_partial, notices_partial, sent_closed, notices_closed
            finally:
                for s in stop:
                    s.set()
                await asyncio.gather(*client_tasks, return_exceptions=True)

    assert asyncio.run(scenario()) == (1, 1, 1, 2, 0, 2)


def test_measure_credits_pull_only_after_catalog_switch_and_notice() -> None:
    async def scenario() -> dict[str, Any]:
        catalog = _LocalCatalog()
        tasks: list[asyncio.Task[Any]] = []

        async def refresh_pull() -> None:
            await asyncio.sleep(0.01)
            await _stub_pull(catalog, session)

        def on_notice() -> None:
            tasks.append(asyncio.get_running_loop().create_task(refresh_pull()))

        session = _StubSession("2025-11-25", on_notice)

        async def on_session_new() -> None:
            await _stub_pull(catalog, session)

        try:
            res = await _measure(
                _StubTarget(on_session_new), catalog, "http://127.0.0.1:9/mcp",
                time.monotonic() + 1.5, ["chat"], {"initial": 0},
            )
            await asyncio.gather(*tasks)
            return res
        finally:
            catalog.listen_handler.close()

    res = asyncio.run(scenario())
    assert res["status"] == "ok" and res["refresh_observed"] is True
    assert res["tools_list_initial"] == 1 and res["tools_list_final"] == 2
    assert res["list_changed_notices_sent"] >= 1 and res["suggested_capabilities"] == "chat,mcp_probe"


def _pid_running(pid: int) -> bool:
    if os.name == "nt":
        out = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True, check=False,
        ).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def test_probe_teardown_finishes_process_tree_exit_outside_observation_timeout(tmp_path: Path) -> None:
    """Default 5s probe timeout on a SIGTERM-ignoring ACP agent: SIGKILL escalation still reaps it."""
    cfg, _ = _write_acp_config(tmp_path, "no-refresh-stubborn", "stubborn-cleanup")
    spec, = load_scan_config(cfg).targets
    target = instantiate_target(spec)
    log_path = tmp_path / "stubborn-cleanup.jsonl"

    async def run_probe() -> dict[str, Any]:
        try:
            res = await probe_target(target, allow_launch=True, l2_ok=True, timeout=5, declared=["chat"])
            events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            pid = next(e["pid"] for e in events if e.get("event") == "start")
            res["alive_after_probe"] = _pid_running(pid)
            return res
        finally:
            # Never leak the stubborn child into the test host even when the assertion target fails.
            if target._worker.exists:
                with contextlib.suppress(Exception):
                    async with asyncio.timeout(10):
                        await target.teardown()

    started = time.monotonic()
    res = asyncio.run(asyncio.wait_for(run_probe(), timeout=30))
    elapsed = time.monotonic() - started
    assert res["status"] == "inconclusive" and res["reason"] == "refresh-not-observed"
    assert res["refresh_observed"] is False and res["suggested_capabilities"] == "chat"
    assert res["alive_after_probe"] is False and target._worker.exists is False
    assert res["cleanup_ok"] is True and "cleanup was not confirmed" not in res["note"]
    assert elapsed < 25
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    methods = [e.get("method") for e in events if e.get("event") == "rpc"]
    assert "session/new" in methods and "session/prompt" not in methods


def test_probe_reports_unconfirmed_cleanup_alongside_probe_result(tmp_path: Path, monkeypatch) -> None:
    cfg, _ = _write_acp_config(tmp_path, "no-tools", "unconfirmed-cleanup")
    spec, = load_scan_config(cfg).targets
    target = instantiate_target(spec)

    async def fake_start() -> None:
        return None

    async def fake_request(method: str, params: dict[str, Any], *, deadline: float) -> dict[str, Any]:
        return {"sessionId": "s-cap"}

    async def failing_teardown() -> None:
        raise RuntimeError("could not confirm that every process started has exited")

    monkeypatch.setattr(target, "_start", fake_start)
    monkeypatch.setattr(target, "_request", fake_request)
    monkeypatch.setattr(target, "teardown", failing_teardown)
    res = asyncio.run(probe_target(target, allow_launch=True, l2_ok=True, timeout=0.6, declared=["chat"]))
    assert res["cleanup_ok"] is False
    assert "Target process cleanup was not confirmed." in res["note"]
    assert res["status"] == "inconclusive" and res["reason"] == "baseline-list-not-observed"
