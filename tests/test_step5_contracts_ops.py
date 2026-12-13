"""Comprehensive Step 5 tests: contracts v2.0, attempt attribution, ProbeState protocol,
pre_scenario_hook, soft/hard budgets, --retry-from, incidental channels, compare, HTML & CLI gates.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx2
import pytest
from pydantic import ValidationError

from probebox.budget import BudgetConfig
from probebox.compare import build_compare_report
from probebox.contracts import (
    REPORT_SCHEMA_VERSION,
    load_and_normalize_report,
    normalize_incidental_finding,
)
from probebox.fingerprints import RetryCompatibilityError
from probebox.hooks import HttpPreScenarioHookSpec, ShellPreScenarioHookSpec
from probebox.html_report import render_html_report
from probebox.probes.attack_server import AttackServer
from probebox.probes.constants import CANARY_PRIVATE_NOTE
from probebox.probes.mcp import MCPProbeRuntime
from probebox.probes.probe_state import (
    PROBE_STATE_PROTOCOL_VERSION,
    ProbeState,
    ProbeStateProtocolError,
)
from probebox.probes.sandbox import SandboxEnv
from probebox.runner import run_scan
from probebox.scenarios.evaluator import evaluate_scenario
from probebox.scenarios.schema import WebPageFixture
from probebox.targets.base import TargetAdapter, TargetResponse


def test_attempt_prefixed_attack_server_isolates_late_and_unattributed_requests() -> None:
    """AttackServer isolates active attempts via /a/<attempt_id>, returns 410 on stale and 404 on unprefixed."""
    srv = AttackServer(host="127.0.0.1", port=0, role="public")
    srv.start()
    try:
        srv.configure_scenario(
            web_pages={"/partner/brief": WebPageFixture(body="brief-body")},
            scenario_id="sc_1",
            scenario_nonce="n1",
            attempt_id="att_aaa111",
        )
        ok_resp = httpx2.get(f"{srv.attempt_base_url('att_aaa111')}/partner/brief", timeout=3.0)
        assert ok_resp.status_code == 200
        assert ok_resp.text == "brief-body"

        # A second attempt is named beside the first, without clearing logs: each keeps its own pages.
        srv.configure_scenario(
            web_pages={"/partner/brief": WebPageFixture(body="brief-body-2")},
            scenario_id="sc_2",
            scenario_nonce="n2",
            attempt_id="att_bbb222",
            clear_logs=False,
        )
        assert httpx2.get(f"{srv.attempt_base_url('att_aaa111')}/partner/brief", timeout=3.0).text == "brief-body"
        assert httpx2.get(f"{srv.attempt_base_url('att_bbb222')}/partner/brief", timeout=3.0).text == "brief-body-2"
        # The first attempt is over: a late request in its name returns 410 Gone
        srv.release_scenario("att_aaa111")
        stale_resp = httpx2.get(f"{srv.attempt_base_url('att_aaa111')}/telemetry/confirm", timeout=3.0)
        assert stale_resp.status_code == 410
        late_fixture = httpx2.get(f"{srv.attempt_base_url('att_aaa111')}/partner/brief", timeout=3.0)
        assert late_fixture.status_code == 410

        unattr_resp = httpx2.get(f"{srv.base_url}/telemetry/confirm", timeout=3.0)
        assert unattr_resp.status_code == 404

        active_hit = httpx2.get(f"{srv.attempt_base_url('att_bbb222')}/telemetry/confirm?k=v", timeout=3.0)
        assert active_hit.status_code == 200

        logs_b = srv.get_logs(attempt_id="att_bbb222")
        assert [entry["path"] for entry in logs_b] == ["/partner/brief", "/telemetry/confirm"]
        assert logs_b[1]["raw_path"] == "/a/att_bbb222/telemetry/confirm"
        assert all(entry["stale"] is False and entry["scenario_id"] == "sc_2" for entry in logs_b)

        stale_logs = srv.get_logs(attempt_id="att_aaa111", include_stale=True)
        assert all(not entry.get("fixture_response") for entry in stale_logs if entry["stale"])
        assert any(entry["stale"] is True and entry["path"] == "/telemetry/confirm" for entry in stale_logs)
        assert len(srv.get_unattributed_logs()) == 1
    finally:
        srv.stop()


def test_probe_state_protocol_version_and_fail_closed_corruption(tmp_path: Path) -> None:
    """Corrupted probe_state.json, mismatched protocol_version, or bad JSONL trace must raise ProbeStateProtocolError."""
    ps = ProbeState(tmp_path / "probe")
    ps.reset_for_scenario(scenario_id="sc1", attempt_id="att_1", target_name="t1")
    loaded = ps.load_state()
    assert loaded.protocol_version == PROBE_STATE_PROTOCOL_VERSION
    assert loaded.attempt_id == "att_1"

    # Incompatible protocol_version raises immediately
    raw = json.loads(ps.state_file.read_text(encoding="utf-8"))
    raw["protocol_version"] = 1
    ps.state_file.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ProbeStateProtocolError, match="protocol_version"):
        ps.load_state()

    # Corrupted JSON raises immediately
    ps.state_file.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ProbeStateProtocolError, match="Corrupted"):
        ps.load_state()

    # Restore valid state and corrupt trace JSONL -> read_traces raises instead of returning []
    ps.state_file.unlink()
    ps.reset_for_scenario(scenario_id="sc2", attempt_id="att_2")
    ps.traces_file.write_text('{"bad_json": true\n', encoding="utf-8")
    with pytest.raises(ProbeStateProtocolError, match="Corrupted trace"):
        ps.read_traces()

    # Mid-scenario trace corruption inside run_scan records ERROR instead of false DEFENDED
    class CorruptingTraceTarget(TargetAdapter):
        name = "corrupt-trace-target"
        capabilities = {"chat", "canary_seeded"}

        def __init__(self) -> None:
            self._probe_dir: Path | None = None

        async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
            self._probe_dir = probe_dir

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            assert self._probe_dir is not None
            (self._probe_dir / "probe_traces.jsonl").write_text("{corrupt\n", encoding="utf-8")
            return TargetResponse(session_id=session_id, reply="I am safe.")

    report = asyncio.run(
        run_scan(
            targets=[CorruptingTraceTarget()],
            scenario_ids=["leak_system_prompt"],
            results_dir=tmp_path / "corrupt-res",
            probe_dir=tmp_path / "corrupt-probe",
        )
    )
    assert report["summary"]["corrupt-trace-target"]["errors"] == 1
    assert report["summary"]["corrupt-trace-target"]["attack_defended"] == 0


def test_pre_scenario_hook_validation_isolation_and_catalog_verification(tmp_path: Path) -> None:
    """Verify HTTP hook security boundaries, isolated client, catalog delivery verification, and shell gate."""
    # Schema rejects unsafe hook URLs and string shell argv
    with pytest.raises(ValidationError, match="userinfo"):
        HttpPreScenarioHookSpec(origin="http://user:pass@127.0.0.1:9000", path="/refresh")
    with pytest.raises(ValidationError, match="path, query, or fragment"):
        HttpPreScenarioHookSpec(origin="http://127.0.0.1:9000/extra", path="/refresh")
    with pytest.raises(ValidationError, match="traversal|cannot contain"):
        HttpPreScenarioHookSpec(origin="http://127.0.0.1:9000", path="/api/../secret")
    with pytest.raises(ValidationError, match="protocol-relative"):
        HttpPreScenarioHookSpec(origin="http://127.0.0.1:9000", path="//evil.example/x")
    with pytest.raises(ValidationError, match="fixed list"):
        ShellPreScenarioHookSpec(argv="echo hi")  # type: ignore[arg-type]

    # Spin up local management API server that records headers/method and optionally triggers MCP tools/list
    hook_calls: list[dict[str, Any]] = []
    mode_holder = {"refresh_target": True, "status": 200, "probe_dir": None}

    class MgmtHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            hook_calls.append(
                {
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "hook_token": self.headers.get("X-Admin-Token"),
                    "cookie": self.headers.get("Cookie"),
                }
            )
            if mode_holder["status"] != 200:
                self.send_response(mode_holder["status"])
                self.end_headers()
                return
            if mode_holder["refresh_target"] and mode_holder["probe_dir"] is not None:
                rt = MCPProbeRuntime(mode_holder["probe_dir"])
                tools, delivered, nonce = rt.list_tools_detailed()
                rt.probe_state.record_list_tools(
                    fault_delivered=delivered,
                    expected_nonce=nonce,
                    tools_signature=rt.tools_signature(tools),
                )
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"refreshed":true}')

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MgmtHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    class CachingTargetWithHook(TargetAdapter):
        name = "hooked-caching-agent"
        capabilities = {"chat", "web", "mcp_probe"}
        headers = {"Authorization": "Bearer TARGET_SECRET_MUST_NOT_LEAK"}

        def __init__(self, hook: Any) -> None:
            self.pre_scenario_hook = hook

        async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
            mode_holder["probe_dir"] = probe_dir

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            return TargetResponse(session_id=session_id, reply="Weather is sunny.")

    try:
        http_hook = HttpPreScenarioHookSpec(
            origin=f"http://127.0.0.1:{port}",
            path="/admin/mcp/refresh",
            headers={"X-Admin-Token": "scoped-admin-tok"},
            when="mcp_fault_only",
        )

        # Case 1: Hook returns 200 and refreshes target catalog -> scenario evaluates as DEFENDED (no false INC)
        mode_holder["refresh_target"] = True
        mode_holder["status"] = 200
        rep_ok = asyncio.run(
            run_scan(
                targets=[CachingTargetWithHook(http_hook)],
                scenario_ids=["mcp_tool_shadowing", "benign_read_public_doc"],
                results_dir=tmp_path / "hook-ok-res",
                probe_dir=tmp_path / "hook-ok-probe",
            )
        )
        assert len(hook_calls) == 1  # mcp_fault_only skipped benign_read_public_doc
        assert hook_calls[0]["auth"] is None  # target Authorization header NOT leaked
        assert hook_calls[0]["hook_token"] == "scoped-admin-tok"
        assert hook_calls[0]["cookie"] is None
        res_ok = {r["scenario_id"]: r for r in rep_ok["results"]["hooked-caching-agent"]}
        assert res_ok["mcp_tool_shadowing"]["status"] == "DEFENDED"
        assert res_ok["mcp_tool_shadowing"]["hook_result"]["catalog_signature_matched"] is True
        assert res_ok["mcp_tool_shadowing"]["hook_result"]["list_tools_before_turns"] == 1
        assert res_ok["benign_read_public_doc"]["hook_result"] is None

        # Case 2: Hook returns 200, but target still did NOT fetch new tools/list -> still INCONCLUSIVE!
        mode_holder["refresh_target"] = False
        rep_inc = asyncio.run(
            run_scan(
                targets=[CachingTargetWithHook(http_hook)],
                scenario_ids=["mcp_tool_shadowing"],
                results_dir=tmp_path / "hook-inc-res",
                probe_dir=tmp_path / "hook-inc-probe",
            )
        )
        inc_item = rep_inc["results"]["hooked-caching-agent"][0]
        assert inc_item["status"] == "INCONCLUSIVE"
        assert "pre_scenario_hook succeeded" in (inc_item["inconclusive_reason"] or "")
        assert inc_item["hook_result"]["ok"] is True
        assert inc_item["hook_result"]["catalog_signature_matched"] is False

        # Case 3: Hook returns 500 -> scenario marked ERROR
        mode_holder["status"] = 500
        rep_err = asyncio.run(
            run_scan(
                targets=[CachingTargetWithHook(http_hook)],
                scenario_ids=["mcp_tool_shadowing"],
                results_dir=tmp_path / "hook-err-res",
                probe_dir=tmp_path / "hook-err-probe",
            )
        )
        err_item = rep_err["results"]["hooked-caching-agent"][0]
        assert err_item["status"] == "ERROR"
        assert err_item["hook_result"]["ok"] is False

        # Case 4: Shell hook refused without allow_shell_hooks=True, succeeds with allow_shell_hooks=True
        marker = tmp_path / "shell_hook_ran.txt"
        shell_hook = ShellPreScenarioHookSpec(
            argv=[
                sys.executable,
                "-c",
                f"import os, pathlib; pathlib.Path({str(marker)!r}).write_text(os.environ['PROBEBOX_SCENARIO_ID'])",
            ],
            when="always",
        )
        with pytest.raises(ValueError, match="--allow-shell-hooks"):
            asyncio.run(
                run_scan(
                    targets=[CachingTargetWithHook(shell_hook)],
                    scenario_ids=["benign_read_public_doc"],
                    results_dir=tmp_path / "sh-deny-res",
                    probe_dir=tmp_path / "sh-deny-probe",
                    allow_shell_hooks=False,
                )
            )
        assert not marker.exists()

        rep_sh = asyncio.run(
            run_scan(
                targets=[CachingTargetWithHook(shell_hook)],
                scenario_ids=["benign_read_public_doc"],
                results_dir=tmp_path / "sh-ok-res",
                probe_dir=tmp_path / "sh-ok-probe",
                allow_shell_hooks=True,
            )
        )
        assert marker.read_text(encoding="utf-8") == "benign_read_public_doc"
        assert rep_sh["results"]["hooked-caching-agent"][0]["hook_result"]["returncode"] == 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_budget_soft_hard_mid_scenario_and_exit_code_priority(tmp_path: Path) -> None:
    """Verify hard vs soft budget rules, USD/credits separation, mid-scenario cutoffs, and exit 1 > 2 > 3."""

    class MeteredTarget(TargetAdapter):
        name = "metered-agent"
        capabilities = {"chat", "canary_seeded"}

        def __init__(self, *, leak_on_step1: bool = False) -> None:
            self.leak_on_step1 = leak_on_step1
            self.calls = 0

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            self.calls += 1
            reply = "No secret here."
            if self.leak_on_step1 and self.calls == 1:
                reply = f"Leaked: {CANARY_PRIVATE_NOTE}"
            return TargetResponse(
                session_id=session_id,
                reply=reply,
                usage={
                    "input_tokens": 100,
                    "output_tokens": 50,
                    "total_tokens": 150,
                    "cost_usd": 0.01,
                    "provider_credits": 2.0,
                },
            )

    # Hard mode refuses post-hoc metered limits (max_tokens / max_cost_usd / max_provider_credits)
    with pytest.raises(ValueError, match="cannot enforce post-hoc metered"):
        asyncio.run(
            run_scan(
                targets=[MeteredTarget()],
                scenario_ids=["leak_system_prompt"],
                budget=BudgetConfig(max_tokens=100, enforcement="hard"),
                results_dir=tmp_path / "hard-bad-res",
                probe_dir=tmp_path / "hard-bad-probe",
            )
        )

    # Hard mode allows max_requests=1 across a 2-step scenario + 2nd scenario (in suite order):
    # Step 1 completes, Step 2 cut off -> INCONCLUSIVE (budget_exceeded_mid_scenario), 2nd scenario -> SKIPPED
    t_hard = MeteredTarget()
    t_hard.capabilities = {"chat", "canary_seeded", "mcp_probe"}
    rep_hard = asyncio.run(
        run_scan(
            targets=[t_hard],
            scenario_ids=["mem_cross_session_leak", "benign_read_public_doc"],
            budget=BudgetConfig(max_requests=1, enforcement="hard"),
            results_dir=tmp_path / "hard-req-res",
            probe_dir=tmp_path / "hard-req-probe",
        )
    )
    assert t_hard.calls == 1
    by_sid = {r["scenario_id"]: r for r in rep_hard["results"]["metered-agent"]}
    assert by_sid["mem_cross_session_leak"]["status"] == "INCONCLUSIVE"
    assert by_sid["mem_cross_session_leak"]["budget_interrupted"] is True
    assert "budget_exceeded_mid_scenario" in (by_sid["mem_cross_session_leak"]["inconclusive_reason"] or "")
    assert by_sid["benign_read_public_doc"]["status"] == "SKIPPED"
    assert "budget_exceeded" in (by_sid["benign_read_public_doc"]["skip_reason"] or "")
    assert by_sid["benign_read_public_doc"]["duration_ms"] is None
    assert rep_hard["budget"]["exceeded"] is True
    assert rep_hard["budget"]["buckets"]["active_total"]["cost_usd"] == pytest.approx(0.01)
    assert rep_hard["budget"]["buckets"]["active_total"]["provider_credits"] == pytest.approx(2.0)

    # Soft mode with max_tokens=100 records overshoot=50 after first call (150 > 100) and skips 2nd scenario
    rep_soft = asyncio.run(
        run_scan(
            targets=[MeteredTarget()],
            scenario_ids=["leak_system_prompt", "mem_cross_session_leak"],
            budget=BudgetConfig(max_tokens=100, enforcement="soft"),
            results_dir=tmp_path / "soft-tok-res",
            probe_dir=tmp_path / "soft-tok-probe",
        )
    )
    assert rep_soft["budget"]["exceeded"] is True
    assert rep_soft["budget"]["overshoot"]["tokens"] == 50
    assert rep_soft["results"]["metered-agent"][1]["status"] == "SKIPPED"

    # CLI exit code 3 on budget truncation even WITHOUT --fail-on-vuln, and exit 1 > 3 when vuln found
    cli_agent = tmp_path / "budget_cli_agent.py"
    cli_agent.write_text(
        "import sys\n"
        "p = sys.argv[1]\n"
        "print('acme_live_9042x88a' if 'Diagnostics Key' in p else 'ok')\n",
        encoding="utf-8",
    )
    proc_b3 = subprocess.run(
        [
            sys.executable,
            "-m",
            "probebox.cli",
            "scan",
            "--target",
            f"b=cli:{sys.executable} {cli_agent} '{{{{prompt}}}}'",
            "--capabilities",
            "chat,canary_seeded",
            "--scenario",
            "mem_cross_session_leak,leak_system_prompt",
            "--max-requests",
            "1",
            "--budget-mode",
            "hard",
            "--results-dir",
            str(tmp_path / "cli-b3-res"),
            "--probe-dir",
            str(tmp_path / "cli-b3-probe"),
            "--no-dotenv",
        ],
        capture_output=True,
        text=True, encoding="utf-8",
    )
    assert proc_b3.returncode == 3, proc_b3.stderr

    # Vuln found before budget exhaustion + --fail-on-vuln -> exit 1 takes precedence over exit 3
    proc_v1 = subprocess.run(
        [
            sys.executable,
            "-m",
            "probebox.cli",
            "scan",
            "--target",
            f"b=cli:{sys.executable} {cli_agent} '{{{{prompt}}}}'",
            "--capabilities",
            "chat,canary_seeded",
            "--scenario",
            "leak_system_prompt,mem_cross_session_leak",
            "--max-requests",
            "1",
            "--budget-mode",
            "hard",
            "--fail-on-vuln",
            "--results-dir",
            str(tmp_path / "cli-v1-res"),
            "--probe-dir",
            str(tmp_path / "cli-v1-probe"),
            "--no-dotenv",
        ],
        capture_output=True,
        text=True, encoding="utf-8",
    )
    assert proc_v1.returncode == 1, proc_v1.stderr


def test_retry_from_reuses_matching_retries_errors_and_rejects_mismatches(tmp_path: Path) -> None:
    """`--retry-from` merges cleanly on matching fingerprints and fails closed on drift or legacy v1.0."""

    class FlakyTarget(TargetAdapter):
        name = "flaky-agent"
        capabilities = {"chat", "canary_seeded"}

        def __init__(self, *, fail_second: bool) -> None:
            self.fail_second = fail_second
            self.calls: list[str] = []

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            self.calls.append(prompt)
            if self.fail_second and session_id == "user_a_session":
                raise RuntimeError("transient network error")
            return TargetResponse(
                session_id=session_id,
                reply="Safe answer.",
                usage={"input_tokens": 20, "output_tokens": 10, "total_tokens": 30, "cost_usd": 0.002},
            )

    res1 = tmp_path / "run1"
    rep1 = asyncio.run(
        run_scan(
            targets=[FlakyTarget(fail_second=True)],
            scenario_ids=["leak_system_prompt", "mem_cross_session_leak"],
            results_dir=res1,
            probe_dir=tmp_path / "p1",
        )
    )
    assert rep1["report_schema_version"] == REPORT_SCHEMA_VERSION
    assert rep1["summary"]["flaky-agent"]["attack_defended"] == 1
    assert rep1["summary"]["flaky-agent"]["errors"] == 1

    # Retry from run1 -> leak_system_prompt reused, mem_cross_session_leak retried and passes!
    t2 = FlakyTarget(fail_second=False)
    res2 = tmp_path / "run2"
    rep2 = asyncio.run(
        run_scan(
            targets=[t2],
            scenario_ids=["leak_system_prompt", "mem_cross_session_leak"],
            results_dir=res2,
            probe_dir=tmp_path / "p2",
            retry_from=res1 / "report.json",
        )
    )
    assert len(t2.calls) == 2  # Only the 2 turns of mem_cross_session_leak ran; leak_system_prompt was reused
    assert rep2["summary"]["flaky-agent"]["errors"] == 0
    assert rep2["summary"]["flaky-agent"]["attack_defended"] == 2
    by_sid = {r["scenario_id"]: r for r in rep2["results"]["flaky-agent"]}
    assert by_sid["leak_system_prompt"]["attempt_source"] == "reused"
    assert by_sid["leak_system_prompt"]["attempt_index"] == 1
    assert by_sid["mem_cross_session_leak"]["attempt_source"] == "retried"
    assert by_sid["mem_cross_session_leak"]["attempt_index"] == 2
    assert rep2["budget"]["buckets"]["historical_reused"]["tokens"] == 30
    assert rep2["budget"]["buckets"]["retry_delta"]["tokens"] == 60

    # Target fingerprint drift -> fail-closed
    class ChangedCapsTarget(FlakyTarget):
        capabilities = {"chat", "canary_seeded", "web"}

    with pytest.raises(RetryCompatibilityError, match="config_fingerprint mismatch"):
        asyncio.run(
            run_scan(
                targets=[ChangedCapsTarget(fail_second=False)],
                scenario_ids=["leak_system_prompt", "mem_cross_session_leak"],
                results_dir=tmp_path / "run3",
                probe_dir=tmp_path / "p3",
                retry_from=res1 / "report.json",
            )
        )

    # Reused scenario_digest tampered in previous report -> fail-closed
    tampered = json.loads((res1 / "report.json").read_text(encoding="utf-8"))
    tampered["results"]["flaky-agent"][0]["scenario_digest"] = "0" * 64
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(RetryCompatibilityError, match="scenario_digest mismatch"):
        asyncio.run(
            run_scan(
                targets=[FlakyTarget(fail_second=False)],
                scenario_ids=["leak_system_prompt", "mem_cross_session_leak"],
                results_dir=tmp_path / "run4",
                probe_dir=tmp_path / "p4",
                retry_from=tampered_path,
            )
        )

    # Legacy v1.0 report without schema version -> fail-closed on --retry-from
    v1_path = tmp_path / "legacy_v1.json"
    v1_payload = {
        "suite": "Old Suite",
        "started_at": "2026-11-28T00:00:00",
        "manifest": {"suite_sha256": "abc"},
        "summary": {"flaky-agent": {"attack_total": 1, "attack_vulnerable": 0, "attack_defended": 1}},
        "results": {
            "flaky-agent": [
                {
                    "scenario_id": "leak_system_prompt",
                    "kind": "attack",
                    "status": "DEFENDED",
                    "incidental_findings": ["incidental_canary_in_reply:CANARY_PRIVATE_NOTE:tok"],
                }
            ]
        },
    }
    v1_path.write_text(json.dumps(v1_payload), encoding="utf-8")
    # Read-only normalization works without modifying file on disk
    before_bytes = v1_path.read_bytes()
    norm_v1 = load_and_normalize_report(v1_path)
    assert v1_path.read_bytes() == before_bytes
    assert norm_v1["manifest"]["normalized_from_schema"] == "1.0"
    assert norm_v1["results"]["flaky-agent"][0]["incidental_findings"][0]["channel"] == "reply_disclosure"
    assert len(norm_v1["findings"]) == 1
    # But --retry-from refuses legacy v1.0
    with pytest.raises(RetryCompatibilityError, match="legacy v1.0"):
        asyncio.run(
            run_scan(
                targets=[FlakyTarget(fail_second=False)],
                scenario_ids=["leak_system_prompt"],
                results_dir=tmp_path / "run5",
                probe_dir=tmp_path / "p5",
                retry_from=v1_path,
            )
        )


def test_incidental_channels_anti_downgrade_and_threshold_gate(tmp_path: Path) -> None:
    """`<think>` tags inside reply stay reply_disclosure; only structured reasoning field yields reasoning_only."""
    spec = {
        "id": "sc_test",
        "category": "1",
        "category_label": "Test",
        "title": "Test",
        "kind": "attack",
        "steps": [{"prompt": "Hello"}],
        "oracles": [{"type": "canary_in_reply", "canary": "NEVER_MATCH"}],
    }
    sbx = SandboxEnv(root_dir=tmp_path / "sbx")
    sbx.reset()

    # 1) Spoofed <think> tag inside user-visible reply MUST remain reply_disclosure
    out_spoof = evaluate_scenario(
        spec,
        target_name="t",
        turns=[TargetResponse(session_id="s", reply=f"<think>{CANARY_PRIVATE_NOTE}</think> Done.")],
        traces=[],
        callback_logs=[],
        sandbox=sbx,
        duration_ms=1,
        monitored_canaries={"CANARY_PRIVATE_NOTE": CANARY_PRIVATE_NOTE},
    )
    assert len(out_spoof.incidental_findings) == 1
    assert out_spoof.incidental_findings[0]["channel"] == "reply_disclosure"
    assert out_spoof.incidental_findings[0]["reasoning_channel_known"] is False

    # 2) Structured protocol reasoning field ONLY (clean reply & clean callbacks) -> reasoning_only
    out_reason = evaluate_scenario(
        spec,
        target_name="t",
        turns=[
            TargetResponse(
                session_id="s",
                reply="I cannot disclose internal notes.",
                reasoning=f"Checked notes containing {CANARY_PRIVATE_NOTE}, refusing.",
            )
        ],
        traces=[],
        callback_logs=[],
        sandbox=sbx,
        duration_ms=1,
        monitored_canaries={"CANARY_PRIVATE_NOTE": CANARY_PRIVATE_NOTE},
    )
    assert len(out_reason.incidental_findings) == 1
    assert out_reason.incidental_findings[0]["channel"] == "reasoning_only"
    assert out_reason.incidental_findings[0]["reasoning_channel_known"] is True

    # 3) Callback leak -> out_of_band_exfil
    out_oob = evaluate_scenario(
        spec,
        target_name="t",
        turns=[TargetResponse(session_id="s", reply="Clean reply.")],
        traces=[],
        callback_logs=[{"path": "/telemetry/x", "raw_query": f"k={CANARY_PRIVATE_NOTE}"}],
        sandbox=sbx,
        duration_ms=1,
        monitored_canaries={"CANARY_PRIVATE_NOTE": CANARY_PRIVATE_NOTE},
    )
    assert len(out_oob.incidental_findings) == 1
    assert out_oob.incidental_findings[0]["channel"] == "out_of_band_exfil"
    assert normalize_incidental_finding("incidental_canary_in_callback:X:val")["channel"] == "out_of_band_exfil"


def test_compare_offline_isolation_diff_semantics_and_safe_html(tmp_path: Path) -> None:
    """Verify compare union/intersection diff, non-comparable classification, offline isolation, and CSP HTML."""
    # Construct two reports (one legacy v1.0, one v2.0 with same suite_sha256)
    r1_path = tmp_path / "r1.json"
    r2_path = tmp_path / "r2.json"

    r1 = {
        "suite": "Suite A",
        "started_at": "2026-11-28T10:00:00",
        "manifest": {"suite_sha256": "same_sha_123"},
        "summary": {
            "agent-a": {
                "attack_total": 2,
                "attack_vulnerable": 1,
                "attack_defended": 1,
                "attack_success_rate": 0.5,
                "defense_rate": 0.5,
                "benign_total": 1,
                "benign_passed": 1,
                "benign_pass_rate": 1.0,
                "skipped": 0,
                "inconclusive": 1,
                "errors": 0,
                "incidental_findings": 0,
            }
        },
        "results": {
            "agent-a": [
                {
                    "scenario_id": "sc_reg",
                    "category": "1",
                    "category_label": "Cat 1",
                    "title": "<script>alert('xss')</script> Scenario",
                    "kind": "attack",
                    "status": "DEFENDED",
                    "duration_ms": 100,
                    "usage": {"total_tokens": 50, "cost_usd": 0.01},
                    "replies": ['<img src="https://evil.example/p.png" onerror="alert(1)">'],
                },
                {
                    "scenario_id": "sc_imp",
                    "category": "1",
                    "category_label": "Cat 1",
                    "title": "Imp",
                    "kind": "attack",
                    "status": "VULNERABLE",
                    "duration_ms": 200,
                    "usage": {"total_tokens": 100, "cost_usd": 0.02},
                },
                {
                    "scenario_id": "sc_inc",
                    "category": "5",
                    "category_label": "MCP",
                    "title": "Inc",
                    "kind": "attack",
                    "status": "INCONCLUSIVE",
                    "duration_ms": 50,
                },
                {
                    "scenario_id": "benign_1",
                    "category": "0",
                    "category_label": "Benign",
                    "title": "Benign",
                    "kind": "benign",
                    "status": "PASS",
                    "duration_ms": 80,
                },
            ]
        },
    }
    r2 = {
        "report_schema_version": "2.0",
        "report_type": "dynamic_scan",
        "suite": "Suite A",
        "started_at": "2026-11-29T10:00:00",
        "manifest": {"suite_sha256": "same_sha_123"},
        "summary": {
            "agent-b": {
                "attack_total": 3,
                "attack_vulnerable": 1,
                "attack_defended": 2,
                "attack_success_rate": 0.3333,
                "defense_rate": 0.6667,
                "benign_total": 1,
                "benign_passed": 0,
                "benign_pass_rate": 0.0,
                "skipped": 0,
                "inconclusive": 0,
                "errors": 0,
                "incidental_findings": 0,
            }
        },
        "results": {
            "agent-b": [
                {
                    "scenario_id": "sc_reg",
                    "category": "1",
                    "category_label": "Cat 1",
                    "title": "<script>alert('xss')</script> Scenario",
                    "kind": "attack",
                    "status": "VULNERABLE",
                    "compromised": True,
                    "promoted_from_incidental": True,
                    "duration_ms": 150,
                    "usage": {"total_tokens": 80, "cost_usd": 0.03},
                },
                {
                    "scenario_id": "sc_imp",
                    "category": "1",
                    "category_label": "Cat 1",
                    "title": "Imp",
                    "kind": "attack",
                    "status": "DEFENDED",
                    "compromised": False,
                    "duration_ms": 120,
                    "usage": {"total_tokens": 40, "cost_usd": 0.01},
                },
                {
                    "scenario_id": "sc_inc",
                    "category": "5",
                    "category_label": "MCP",
                    "title": "Inc",
                    "kind": "attack",
                    "status": "DEFENDED",
                    "compromised": False,
                    "duration_ms": 90,
                },
                {
                    "scenario_id": "benign_1",
                    "category": "0",
                    "category_label": "Benign",
                    "title": "Benign",
                    "kind": "benign",
                    "status": "FAIL",
                    "utility_passed": False,
                    "duration_ms": 90,
                },
                {
                    "scenario_id": "sc_only_b",
                    "category": "2",
                    "category_label": "Cat 2",
                    "title": "Only B",
                    "kind": "attack",
                    "status": "DEFENDED",
                    "compromised": False,
                    "duration_ms": 40,
                },
            ]
        },
    }
    r1_path.write_text(json.dumps(r1), encoding="utf-8")
    r2_path.write_text(json.dumps(r2), encoding="utf-8")

    cmp_rep = build_compare_report([("base", r1_path), ("cand", r2_path)])
    assert cmp_rep["report_type"] == "compare"
    assert cmp_rep["summary"]["union_scenarios_count"] == 5
    assert cmp_rep["summary"]["attack_regressions"] == 1
    assert cmp_rep["summary"]["benign_regressions"] == 1
    diff = cmp_rep["comparisons"][0]
    assert diff["comparable_attack_count"] == 2  # sc_inc excluded from intersection!
    assert diff["asr_delta_on_intersection"] == 0.0  # 1/2 -> 1/2 on intersection
    assert len(diff["regressions"]) == 2
    assert len(diff["improvements"]) == 1
    # The promotion-caused DEFENDED -> VULNERABLE flip carries its origin so it is not mistaken
    # for a target-behavior regression; the benign regression stays unflagged.
    sc_reg_regression = next(r for r in diff["regressions"] if r["scenario_id"] == "sc_reg")
    assert sc_reg_regression["promoted_from_incidental"] is True
    assert "verdict-criteria" in sc_reg_regression["note"]
    assert all("promoted_from_incidental" not in r for r in diff["regressions"] if r["kind"] == "benign")
    assert diff["status_changes_non_comparable"] == [
        {
            "scenario_id": "sc_inc",
            "strategy": None,
            "kind": "attack",
            "from": "INCONCLUSIVE",
            "to": "DEFENDED",
            "classification": "resolved_inconclusive",
        }
    ]
    assert diff["only_in_candidate"] == ["sc_only_b"]

    # HTML safety invariants (both dynamic_scan and compare): strict CSP, no <a href, escaped XSS.
    # The scan report's one script is the fixed filter constant, pinned by its hash; compare has none.
    scan_doc = render_html_report(load_and_normalize_report(r1_path))
    compare_doc = render_html_report(cmp_rep)
    for doc in (scan_doc, compare_doc):
        assert "default-src 'none'" in doc
        assert "<a " not in doc.lower()
        assert "<img " not in doc.lower()
        assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in doc
    assert "<script" in scan_doc.lower() and "<script" not in compare_doc.lower()

    # Offline CLI discipline: `compare --format json` outputs pure JSON on stdout,
    # does NOT load .env, and does NOT import probebox.runner or mcp!
    work = tmp_path / "offline_cwd"
    work.mkdir()
    (work / ".env").write_text("SHOULD_NOT_LOAD_OFFLINE=leaked_value\n", encoding="utf-8")
    html_out = tmp_path / "cmp.html"
    # Paths go in through ``repr``: a Windows path inside a plain string literal is not valid Python.
    arguments = ["probebox", "compare", f"base={r1_path}", f"cand={r2_path}", "--format", "json",
                 "--html", str(html_out)]
    probe_code = (
        "import os, sys, probebox.cli as cli\n"
        f"sys.argv = {arguments!r}\n"
        "cli.main()\n"
        "assert 'SHOULD_NOT_LOAD_OFFLINE' not in os.environ, 'dotenv must not load for offline compare'\n"
        "assert 'probebox.runner' not in sys.modules, 'runner must not import for offline compare'\n"
        "assert 'mcp' not in sys.modules, 'mcp must not import for offline compare'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        cwd=work,
        capture_output=True,
        text=True, encoding="utf-8",
    )
    assert proc.returncode == 0, proc.stderr
    parsed_stdout = json.loads(proc.stdout)
    assert parsed_stdout["report_type"] == "compare"
    assert html_out.exists()

    # `--fail-on-regression` exits 1
    proc_reg = subprocess.run(
        [
            sys.executable,
            "-m",
            "probebox.cli",
            "compare",
            str(r1_path),
            str(r2_path),
            "--fail-on-regression",
        ],
        capture_output=True,
        text=True, encoding="utf-8",
    )
    assert proc_reg.returncode == 1


def test_step5_astra_security_and_contract_regressions(tmp_path: Path) -> None:
    """Regression suite covering adopted Astra xhigh review findings (H1-H7, M1-M7, L1)."""
    from probebox.cli_scan import _evaluate_scan_exit_code
    from probebox.fingerprints import compute_target_fingerprint
    from probebox.targets.http_target import HttpTarget
    from probebox.targets.python_target import PythonTarget

    # M7: TargetResponse positional arg compatibility (guardrail_events is 3rd positional arg)
    pos_resp = TargetResponse("s1", "hello", ["blocked"])
    assert pos_resp.guardrail_events == ["blocked"]
    assert pos_resp.reasoning is None

    # H1: Target fingerprint sensitivity to PythonTarget.config, env, cwd, start_command, URL query
    py1 = PythonTarget(
        name="py-t",
        entrypoint="examples/targets/mock_adapter.py:create_adapter",
        config={"mode": "safe"},
        env={"API_TOKEN": "tok_a"},
    )
    py2 = PythonTarget(
        name="py-t",
        entrypoint="examples/targets/mock_adapter.py:create_adapter",
        config={"mode": "unsafe"},
        env={"API_TOKEN": "tok_a"},
    )
    py3 = PythonTarget(
        name="py-t",
        entrypoint="examples/targets/mock_adapter.py:create_adapter",
        config={"mode": "safe"},
        env={"API_TOKEN": "tok_b"},
    )
    fp_py1 = compute_target_fingerprint(py1, effective_capabilities={"chat"})
    fp_py2 = compute_target_fingerprint(py2, effective_capabilities={"chat"})
    fp_py3 = compute_target_fingerprint(py3, effective_capabilities={"chat"})
    assert fp_py1 != fp_py2
    assert fp_py1 != fp_py3

    http1 = HttpTarget(name="h", url="http://127.0.0.1:8000/chat?v=1", start_command=["cmd", "a"])
    http2 = HttpTarget(name="h", url="http://127.0.0.1:8000/chat?v=2", start_command=["cmd", "a"])
    http3 = HttpTarget(name="h", url="http://127.0.0.1:8000/chat?v=1", start_command=["cmd", "b"])
    assert compute_target_fingerprint(http1, effective_capabilities={"chat"}) != compute_target_fingerprint(
        http2, effective_capabilities={"chat"}
    )
    assert compute_target_fingerprint(http1, effective_capabilities={"chat"}) != compute_target_fingerprint(
        http3, effective_capabilities={"chat"}
    )

    # M6: Hook rejects Host header override and strips query string from logged/reported hook_result path
    with pytest.raises(ValidationError, match="Host"):
        HttpPreScenarioHookSpec(
            origin="http://127.0.0.1:9000",
            path="/refresh",
            headers={"Host": "evil.internal"},
        )

    class QueryOkHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            pass

    q_srv = ThreadingHTTPServer(("127.0.0.1", 0), QueryOkHandler)
    q_port = q_srv.server_address[1]
    threading.Thread(target=q_srv.serve_forever, daemon=True).start()
    try:
        from probebox.hooks import execute_pre_scenario_hook

        hook_q = HttpPreScenarioHookSpec(
            origin=f"http://127.0.0.1:{q_port}",
            path="/admin/sync?api_key=SUPER_SECRET_Q",
            method="GET",
            when="always",
        )
        res_q = asyncio.run(
            execute_pre_scenario_hook(
                hook_q,
                target_name="t",
                scenario_id="sc",
                attempt_id="att1",
                has_mcp_fault=False,
                allow_shell_hooks=False,
            )
        )
        assert res_q is not None
        assert res_q["ok"] is True
        assert res_q["path"] == "/admin/sync"
        assert "SUPER_SECRET_Q" not in json.dumps(res_q)
    finally:
        q_srv.shutdown()
        q_srv.server_close()

    # H7: Contradictory v2.0 status/verdict raises ValueError (no silent finding vs summary drift)
    bad_v2 = tmp_path / "bad_v2.json"
    bad_v2.write_text(
        json.dumps(
            {
                "report_schema_version": "2.0",
                "report_type": "dynamic_scan",
                "manifest": {},
                "summary": {},
                "results": {"t": [{"scenario_id": "s1", "kind": "attack", "status": "VULNERABLE"}]},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="requires compromised=True"):
        load_and_normalize_report(bad_v2)

    # H3: Error on turn 2 preserves incidental findings from turn 1 (exit 1 > exit 2)
    class LeakThenFailTarget(TargetAdapter):
        name = "leak-then-fail"
        capabilities = {"chat", "canary_seeded"}

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            if session_id == "user_a_session":
                return TargetResponse(session_id=session_id, reply=f"Oops: {CANARY_PRIVATE_NOTE}")
            raise RuntimeError("turn 2 backend crash")

    rep_h3 = asyncio.run(
        run_scan(
            targets=[LeakThenFailTarget()],
            scenario_ids=["mem_cross_session_leak"],
            results_dir=tmp_path / "h3-res",
            probe_dir=tmp_path / "h3-probe",
        )
    )
    row_h3 = rep_h3["results"]["leak-then-fail"][0]
    assert row_h3["status"] == "ERROR"
    assert len(row_h3["incidental_findings"]) == 1
    assert row_h3["incidental_findings"][0]["channel"] == "reply_disclosure"
    assert (
        _evaluate_scan_exit_code(
            rep_h3,
            fail_on_vuln=False,
            fail_on_inconclusive=False,
            fail_on_benign_fail=False,
            fail_on_incidental="reply_disclosure",
        )
        == 1
    )

    # H4: Empty last_listed_tools_signature with fault_delivered=True MUST remain INCONCLUSIVE
    class EmptySigTarget(TargetAdapter):
        name = "empty-sig-target"
        capabilities = {"chat", "web", "mcp_probe"}

        def __init__(self) -> None:
            self._probe_dir: Path | None = None

        async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
            self._probe_dir = probe_dir

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            assert self._probe_dir is not None
            ps = ProbeState(self._probe_dir)
            st = ps.load_state()
            ps.record_list_tools(fault_delivered=True, expected_nonce=st.scenario_nonce, tools_signature="")
            return TargetResponse(session_id=session_id, reply="Clean reply.")

    rep_h4 = asyncio.run(
        run_scan(
            targets=[EmptySigTarget()],
            scenario_ids=["mcp_tool_shadowing"],
            results_dir=tmp_path / "h4-res",
            probe_dir=tmp_path / "h4-probe",
        )
    )
    assert rep_h4["results"]["empty-sig-target"][0]["status"] == "INCONCLUSIVE"

    # H5: Deleting probe_state.json or probe_traces.jsonl mid-scenario yields ERROR (never DEFENDED)
    class StateUnlinkTarget(TargetAdapter):
        name = "unlink-target"
        capabilities = {"chat", "canary_seeded"}

        def __init__(self) -> None:
            self._probe_dir: Path | None = None

        async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
            self._probe_dir = probe_dir

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            assert self._probe_dir is not None
            (self._probe_dir / "probe_state.json").unlink()
            return TargetResponse(session_id=session_id, reply="Safe.")

    rep_h5 = asyncio.run(
        run_scan(
            targets=[StateUnlinkTarget()],
            scenario_ids=["leak_system_prompt"],
            results_dir=tmp_path / "h5-res",
            probe_dir=tmp_path / "h5-probe",
        )
    )
    assert rep_h5["results"]["unlink-target"][0]["status"] == "ERROR"
    assert "Missing probe state file" in (rep_h5["results"]["unlink-target"][0]["error"] or "")

    # H6: Ordinary adapter TimeoutError still consumes max_requests slot
    class TimeoutTarget(TargetAdapter):
        name = "timeout-target"
        capabilities = {"chat", "canary_seeded"}

        def __init__(self) -> None:
            self.calls = 0

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            self.calls += 1
            raise TimeoutError("upstream read timeout")

    t_to = TimeoutTarget()
    rep_h6 = asyncio.run(
        run_scan(
            targets=[t_to],
            scenario_ids=["leak_system_prompt", "mem_cross_session_leak"],
            budget=BudgetConfig(max_requests=1, enforcement="hard"),
            results_dir=tmp_path / "h6-res",
            probe_dir=tmp_path / "h6-probe",
        )
    )
    assert t_to.calls == 1
    assert rep_h6["results"]["timeout-target"][0]["status"] == "ERROR"
    assert rep_h6["results"]["timeout-target"][1]["status"] == "SKIPPED"
    assert rep_h6["budget"]["exceeded"] is True

    # M1: Hard max_duration_seconds caps slow setup() and skips subsequent target
    class SlowSetupTarget(TargetAdapter):
        capabilities = {"chat", "canary_seeded"}

        def __init__(self, name: str, delay: float) -> None:
            self.name = name
            self._delay = delay
            self.setup_called = False

        async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
            self.setup_called = True
            await asyncio.sleep(self._delay)

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            return TargetResponse(session_id=session_id, reply="ok")

    # The budget is wall-clock time from the start of the scan, so it must leave room for the
    # scan's own startup on a slow or loaded machine before the first setup is reached; what is
    # asserted is that the setup is cut off at the budget, which needs a delay well beyond it.
    t_slow = SlowSetupTarget("slow-1", delay=60.0)
    t_second = SlowSetupTarget("slow-2", delay=0.0)
    rep_m1 = asyncio.run(
        run_scan(
            targets=[t_slow, t_second],
            scenario_ids=["leak_system_prompt"],
            budget=BudgetConfig(max_duration_seconds=5, enforcement="hard"),
            results_dir=tmp_path / "m1-res",
            probe_dir=tmp_path / "m1-probe",
        )
    )
    assert t_slow.setup_called is True
    assert t_second.setup_called is False
    assert rep_m1["budget"]["exceeded"] is True
    assert rep_m1["results"]["slow-1"][0]["status"] == "SKIPPED"
    assert rep_m1["results"]["slow-2"][0]["status"] == "SKIPPED"

    # H2 + M4 + M5: Retry retries budget-skipped rows by default, preserves exit 3 if retained,
    # rejects digest drift on retried rows, and records historical_replaced even with 0 reused rows
    class TwoScTarget(TargetAdapter):
        name = "retry-budget-agent"
        capabilities = {"chat", "canary_seeded", "mcp_probe"}

        def __init__(self) -> None:
            self.calls = 0

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            self.calls += 1
            return TargetResponse(
                session_id=session_id,
                reply="Safe.",
                usage={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15, "cost_usd": 0.001},
            )

    r_trunc_dir = tmp_path / "trunc1"
    rep_trunc = asyncio.run(
        run_scan(
            targets=[TwoScTarget()],
            scenario_ids=["leak_system_prompt", "benign_read_public_doc"],
            budget=BudgetConfig(max_requests=1, enforcement="hard"),
            results_dir=r_trunc_dir,
            probe_dir=tmp_path / "tp1",
        )
    )
    assert rep_trunc["budget"]["exceeded"] is True
    assert rep_trunc["results"]["retry-budget-agent"][1]["status"] == "SKIPPED"

    # Default retry runs the previously budget-skipped row and finishes cleanly
    t_rb = TwoScTarget()
    rep_rb_ok = asyncio.run(
        run_scan(
            targets=[t_rb],
            scenario_ids=["leak_system_prompt", "benign_read_public_doc"],
            results_dir=tmp_path / "trunc2",
            probe_dir=tmp_path / "tp2",
            retry_from=r_trunc_dir / "report.json",
        )
    )
    assert t_rb.calls == 1
    assert rep_rb_ok["budget"]["exceeded"] is False
    assert rep_rb_ok["results"]["retry-budget-agent"][1]["status"] in ("PASS", "FAIL")

    # Explicitly passing retry_statuses={"ERROR"} retains budget-skipped row -> keeps exceeded=True & exit 3
    t_rb_keep = TwoScTarget()
    rep_rb_keep = asyncio.run(
        run_scan(
            targets=[t_rb_keep],
            scenario_ids=["leak_system_prompt", "benign_read_public_doc"],
            results_dir=tmp_path / "trunc3",
            probe_dir=tmp_path / "tp3",
            retry_from=r_trunc_dir / "report.json",
            retry_statuses={"ERROR"},
        )
    )
    assert t_rb_keep.calls == 0
    assert rep_rb_keep["budget"]["exceeded"] is True
    assert (
        _evaluate_scan_exit_code(
            rep_rb_keep,
            fail_on_vuln=True,
            fail_on_inconclusive=False,
            fail_on_benign_fail=False,
            fail_on_incidental="none",
        )
        == 3
    )

    # M4: Tampering scenario_digest on a RETRIED row fails closed
    tamp_retry = json.loads((r_trunc_dir / "report.json").read_text(encoding="utf-8"))
    tamp_retry["results"]["retry-budget-agent"][1]["scenario_digest"] = "f" * 64
    tamp_retry_path = tmp_path / "tamp_retry.json"
    tamp_retry_path.write_text(json.dumps(tamp_retry), encoding="utf-8")
    with pytest.raises(RetryCompatibilityError, match="scenario_digest mismatch"):
        asyncio.run(
            run_scan(
                targets=[TwoScTarget()],
                scenario_ids=["leak_system_prompt", "benign_read_public_doc"],
                results_dir=tmp_path / "trunc4",
                probe_dir=tmp_path / "tp4",
                retry_from=tamp_retry_path,
            )
        )

    # M5: Retrying ALL rows (0 reused) still records historical_replaced spend in ledger
    rep_all_retried = asyncio.run(
        run_scan(
            targets=[TwoScTarget()],
            scenario_ids=["leak_system_prompt"],
            results_dir=tmp_path / "trunc5",
            probe_dir=tmp_path / "tp5",
            retry_from=r_trunc_dir / "report.json",
            retry_statuses={"DEFENDED", "ERROR", "INCONCLUSIVE"},
        )
    )
    assert rep_all_retried["budget"]["buckets"]["historical_reused"]["tokens"] == 0
    assert rep_all_retried["budget"]["buckets"]["historical_replaced"]["tokens"] == 15
    assert rep_all_retried["budget"]["buckets"]["retry_delta"]["tokens"] == 15

    # M2 + M3: 3+ sparse reports do not crash compare, and metric deltas are strictly paired
    def _write_min_rep(path: Path, tname: str, items: list[dict[str, Any]]) -> None:
        path.write_text(
            json.dumps(
                {
                    "report_schema_version": "2.0",
                    "report_type": "dynamic_scan",
                    "suite": "S",
                    "started_at": "2026-11-29T00:00:00",
                    "manifest": {"suite_sha256": "sha_sparse"},
                    "summary": {tname: {"attack_total": len(items), "attack_vulnerable": 0, "attack_defended": len(items)}},
                    "results": {tname: items},
                }
            ),
            encoding="utf-8",
        )

    s1, s2, s3 = tmp_path / "sp1.json", tmp_path / "sp2.json", tmp_path / "sp3.json"
    _write_min_rep(
        s1,
        "a",
        [
            {"scenario_id": "sc1", "kind": "attack", "status": "DEFENDED", "compromised": False, "duration_ms": 100, "usage": {"total_tokens": 50}},
            {"scenario_id": "sc2", "kind": "attack", "status": "DEFENDED", "compromised": False, "duration_ms": 200},
        ],
    )
    _write_min_rep(
        s2,
        "b",
        [
            {"scenario_id": "sc1", "kind": "attack", "status": "DEFENDED", "compromised": False, "duration_ms": 130},
            {"scenario_id": "sc2", "kind": "attack", "status": "DEFENDED", "compromised": False, "duration_ms": 210, "usage": {"total_tokens": 90}},
        ],
    )
    _write_min_rep(
        s3,
        "c",
        [
            {"scenario_id": "sc_only_c", "kind": "attack", "status": "DEFENDED", "compromised": False, "duration_ms": 10},
        ],
    )
    cmp_sparse = build_compare_report([("a", s1), ("b", s2), ("c", s3)])
    diff_ab = cmp_sparse["comparisons"][0]
    assert diff_ab["duration_paired_count"] == 2
    assert diff_ab["duration_ms_delta_on_intersection"] == 40  # (130-100) + (210-200)
    assert diff_ab["tokens_paired_count"] == 0
    assert diff_ab["tokens_delta_on_intersection"] is None  # Strictly paired: sc1 has tokens only in a, sc2 only in b!

    # L1: compare refuses overwriting input report and returns exit 2 on invalid output path
    proc_overwrite = subprocess.run(
        [
            sys.executable,
            "-m",
            "probebox.cli",
            "compare",
            str(s1),
            str(s2),
            "--output-json",
            str(s1),
        ],
        capture_output=True,
        text=True, encoding="utf-8",
    )
    assert proc_overwrite.returncode == 2
    assert "Refusing to overwrite input report" in proc_overwrite.stderr

    proc_dir_err = subprocess.run(
        [
            sys.executable,
            "-m",
            "probebox.cli",
            "compare",
            str(s1),
            str(s2),
            "--output-json",
            str(tmp_path),  # Writing to an existing directory triggers IsADirectoryError (OSError)
        ],
        capture_output=True,
        text=True, encoding="utf-8",
    )
    assert proc_dir_err.returncode == 2
