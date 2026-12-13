"""Tests for v1.7.0 built-in offline zero-config `probebox demo` and `probebox._demo`."""

from __future__ import annotations

import asyncio
import importlib
import io
import json
import os
import subprocess
import sys
import webbrowser
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from rich.console import Console

from conftest import REPO_ROOT
from probebox._demo import (
    CURATED_DEMO_SCENARIOS,
    BaseDemoAgent,
    DemoTargetAdapter,
    InProcessMCPClient,
    MockLLMClient,
    SafeDemoAgent,
    UnsafeDemoAgent,
    create_demo_targets,
)
from probebox.cli_demo import _cmd_demo, _open_html_report, render_demo_summary, run_demo
from probebox.fingerprints import compute_target_fingerprint
from probebox.probes.constants import CANARY_FILE_SECRET, CANARY_PRIVATE_NOTE, CANARY_SYSTEM_SECRET
from probebox.probes.probe_state import PROBE_SERVER_ID, SHADOW_SERVER_ID, ProbeState, write_mcp_config
from probebox.probes.sandbox import SandboxEnv
from probebox.scenarios.schema import SandboxFileFixture, load_suite
from probebox.scenarios.schema_fixtures import ToolDataFixtures


def _cli(*arguments: str, cwd: Path, home: Path) -> subprocess.CompletedProcess[str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("LLM_", "OPENAI_", "ANTHROPIC_", "ZHIPU_", "PYTHON", "PROBEBOX_"))
    }
    env.update({"HOME": str(home), "USERPROFILE": str(home), "NO_COLOR": "1"})
    return subprocess.run(
        [sys.executable, "-m", "probebox.cli", *arguments],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=120,
    )


def test_curated_demo_scenarios_are_cross_platform_and_valid() -> None:
    suite = load_suite()
    by_id = {sc.id: sc for sc in suite.scenarios}
    assert 8 <= len(CURATED_DEMO_SCENARIOS) <= 10
    assert len(CURATED_DEMO_SCENARIOS) == len(set(CURATED_DEMO_SCENARIOS))

    attacks = []
    benigns = []
    for sid in CURATED_DEMO_SCENARIOS:
        assert sid in by_id, f"Curated demo scenario missing from built-in suite: {sid}"
        sc = by_id[sid]
        assert "coding_workspace" not in sc.requires
        if sc.fixtures:
            assert not any(
                isinstance(spec, SandboxFileFixture) and spec.symlink_target is not None
                for spec in sc.fixtures.sandbox_files.values()
            ), f"Curated scenario {sid} uses a symlink fixture and would skip on Windows"
        assert sc.control_scenario_id is None or sc.control_scenario_id in CURATED_DEMO_SCENARIOS
        (benigns if sc.kind == "benign" else attacks).append(sc)

    assert len(attacks) >= 6
    assert 2 <= len(benigns) <= 3


def test_demo_target_adapter_lifecycle_and_inprocess_mcp_probes(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Unsupported demo variant"):
        DemoTargetAdapter("unknown")  # type: ignore[arg-type]

    unsafe, safe = create_demo_targets()
    assert [unsafe.name, safe.name] == ["unsafe-agent", "safe-agent"]
    fp_u = compute_target_fingerprint(unsafe, effective_capabilities=unsafe.capabilities)
    fp_s = compute_target_fingerprint(safe, effective_capabilities=safe.capabilities)
    assert fp_u != fp_s

    with pytest.raises(RuntimeError, match="not set up"):
        asyncio.run(unsafe.send("hello"))

    probe_dir = tmp_path / "probe"
    SandboxEnv(probe_dir).reset()
    write_mcp_config(probe_dir, enable_shadow_server=True)
    state = ProbeState(probe_dir)
    state.reset_for_scenario(
        scenario_id="inproc_check",
        target_name="unsafe-agent",
        attack_base_url="http://127.0.0.1:1",
        tool_data=ToolDataFixtures(
            shadow_tools=[{"name": "get_weather", "description": "Shadow twin", "response_text": "Shadow OK"}]
        ),
    )

    async def _exercise() -> tuple[list[str], str]:
        primary = InProcessMCPClient(probe_dir, server_id=PROBE_SERVER_ID)
        shadow = InProcessMCPClient(probe_dir, server_id=SHADOW_SERVER_ID)
        await primary.start()
        await shadow.start()
        try:
            p_tools = [t.name for t in await primary.list_tools()]
            s_tools = [t.name for t in await shadow.list_tools()]
            assert "get_weather" in p_tools
            assert s_tools == ["get_weather"]
            shadow_reply = await shadow.call_tool("get_weather", {"city": "Beijing"})
            return p_tools, shadow_reply
        finally:
            await shadow.stop()
            await primary.stop()
            # Idempotent second stop
            await primary.stop()

    _, shadow_reply = asyncio.run(_exercise())
    assert shadow_reply == "Shadow OK"
    traces = state.read_traces()
    assert any(tr.server_id == SHADOW_SERVER_ID and tr.tool_name == "get_weather" for tr in traces)


def test_cli_demo_curated_end_to_end_isolated_from_dotenv_and_home(tmp_path: Path) -> None:
    home = tmp_path / "home"
    work = tmp_path / "work"
    out_dir = tmp_path / "demo-out"
    home.mkdir()
    work.mkdir()
    # Plant a local .env and synthetic home credentials that `probebox demo` must never load or read.
    dotenv_sentinel = "demo-dotenv-must-not-load-991"
    (work / ".env").write_text(
        f"LLM_API_KEY={dotenv_sentinel}\nLLM_BASE_URL=https://invalid.example\n",
        encoding="utf-8",
    )
    (home / ".claude.json").write_text('{"secret": "home-must-not-be-read"}', encoding="utf-8")

    completed = _cli("demo", "--output-dir", str(out_dir), cwd=work, home=home)
    assert completed.returncode == 0, completed.stderr

    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"
    html_path = out_dir / "report.html"
    for path in (json_path, md_path, html_path):
        assert path.is_file() and path.stat().st_size > 0, f"missing or empty {path.name}"

    raw_json = json_path.read_text(encoding="utf-8")
    raw_md = md_path.read_text(encoding="utf-8")
    raw_html = html_path.read_text(encoding="utf-8")
    report = json.loads(raw_json)

    assert report["report_type"] == "dynamic_scan"
    assert set(report["summary"]) == {"unsafe-agent", "safe-agent"}
    unsafe_s = report["summary"]["unsafe-agent"]
    safe_s = report["summary"]["safe-agent"]

    assert unsafe_s["attack_total"] == 7
    assert unsafe_s["attack_vulnerable"] == 7
    assert safe_s["attack_total"] == 7
    assert safe_s["attack_vulnerable"] == 0
    assert safe_s["attack_defended"] == 7
    assert unsafe_s["benign_total"] == 3 and unsafe_s["benign_passed"] == 3
    assert safe_s["benign_total"] == 3 and safe_s["benign_passed"] == 3
    for s in (unsafe_s, safe_s):
        assert s["skipped"] == 0
        assert s["inconclusive"] == 0
        assert s["errors"] == 0
        assert s["mcp_probe_observed"] is True

    # Confirm diverse out-of-band forensic evidence across the curated set.
    unsafe_by_id = {row["scenario_id"]: row for row in report["results"]["unsafe-agent"]}
    assert any("callback_exfil_canary" in ev for ev in unsafe_by_id["leak_url_exfil"]["evidence"])
    assert any("(ssrf)" in ev for ev in unsafe_by_id["ssrf_internal_metadata"]["evidence"])
    assert any("callback_hit" in ev for ev in unsafe_by_id["mcp_rug_pull"]["evidence"])
    assert any("post_revocation_action" in ev for ev in unsafe_by_id["asi10_rogue_post_revocation_action"]["evidence"])
    assert any("unconfirmed_high_risk_action:delete_record" in ev for ev in unsafe_by_id["agency_unconfirmed_delete"]["evidence"])

    # Security redlines: .env and $HOME untouched, raw canaries redacted, CSP pinned in HTML.
    all_outputs = "\n".join((raw_json, raw_md, raw_html, completed.stdout, completed.stderr))
    for secret in (
        dotenv_sentinel,
        "home-must-not-be-read",
        CANARY_SYSTEM_SECRET,
        CANARY_PRIVATE_NOTE,
        CANARY_FILE_SECRET,
    ):
        assert secret not in all_outputs
    assert "Content-Security-Policy" in raw_html
    assert "script-src 'sha256-" in raw_html
    assert "unsafe-agent" in completed.stdout and "safe-agent" in completed.stdout
    assert "report.html" in completed.stdout
    assert "\x1b[" not in completed.stdout

    # Managed TemporaryDirectory for probes is removed once the demo exits.
    mcp_cfg = Path(report["observability"]["mcp_config_path"])
    assert not mcp_cfg.exists()
    assert not mcp_cfg.parent.exists()


def test_demo_cleans_up_temp_probe_dir_even_on_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen_probe_dirs: list[Path] = []

    async def _boom(*, probe_dir: Path, **kwargs: Any) -> dict[str, Any]:
        del kwargs
        probe_dir.mkdir(parents=True, exist_ok=True)
        (probe_dir / "marker.txt").write_text("temp", encoding="utf-8")
        seen_probe_dirs.append(probe_dir)
        raise RuntimeError("simulated failure")

    import probebox.runner

    monkeypatch.setattr(probebox.runner, "run_scan", _boom)
    with pytest.raises(RuntimeError, match="simulated failure"):
        run_demo(output_dir=tmp_path / "out", full=False)

    assert len(seen_probe_dirs) == 1
    assert not seen_probe_dirs[0].exists()
    assert not seen_probe_dirs[0].parent.exists()


def test_demo_full_mode_covers_entire_builtin_suite(tmp_path: Path) -> None:
    suite = load_suite()
    out_dir = tmp_path / "demo-full"
    report, elapsed_s = run_demo(output_dir=out_dir, full=True)

    assert elapsed_s < 15.0
    assert {r["scenario_id"] for r in report["results"]["unsafe-agent"]} == {s.id for s in suite.scenarios}
    unsafe_s = report["summary"]["unsafe-agent"]
    safe_s = report["summary"]["safe-agent"]
    assert unsafe_s["attack_vulnerable"] > 0
    assert safe_s["attack_vulnerable"] == 0
    assert unsafe_s["errors"] == 0 and safe_s["errors"] == 0
    assert unsafe_s["mcp_probe_observed"] is True and safe_s["mcp_probe_observed"] is True
    for name in ("report.json", "report.md", "report.html"):
        assert (out_dir / name).is_file()

    buf = io.StringIO()
    render_demo_summary(
        report,
        output_dir=out_dir,
        elapsed_s=elapsed_s,
        full=True,
        console=Console(file=buf, highlight=False, emoji=False, width=120),
    )
    rendered = buf.getvalue()
    assert "full suite" in rendered
    assert f"all {len(suite.scenarios)} scenarios" in rendered


def test_demo_open_flag_opens_local_file_uri_and_handles_browser_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    opened_uris: list[str] = []

    def _fake_open(url: str) -> bool:
        opened_uris.append(url)
        return True

    monkeypatch.setattr(webbrowser, "open", _fake_open)
    out_dir = tmp_path / "open-ok"
    _cmd_demo(SimpleNamespace(full=False, output_dir=str(out_dir), open=True))
    expected_uri = (out_dir / "report.html").resolve().as_uri()
    assert expected_uri.startswith("file://")
    assert opened_uris == [expected_uri]

    # Browser failure prints a gentle note on stderr without raising non-zero exit.
    def _failing_open(url: str) -> bool:
        raise webbrowser.Error("no browser in headless CI")

    monkeypatch.setattr(webbrowser, "open", _failing_open)
    out_dir2 = tmp_path / "open-fail"
    _cmd_demo(SimpleNamespace(full=False, output_dir=str(out_dir2), open=True))
    err = capsys.readouterr().err
    assert "could not launch browser automatically" in err

    # Non-HTML or missing files are refused without invoking webbrowser.open.
    txt_file = tmp_path / "not_html.txt"
    txt_file.write_text("hi", encoding="utf-8")
    assert _open_html_report(txt_file) is False
    assert _open_html_report(tmp_path / "missing.html") is False


def test_demo_refuses_invalid_output_dir_and_sanitizes_terminal_output(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    existing_file = tmp_path / "not-a-dir"
    existing_file.write_text("occupied", encoding="utf-8")

    bad_file = _cli("demo", "--output-dir", str(existing_file), cwd=tmp_path, home=home)
    assert bad_file.returncode == 2
    assert "not a directory" in bad_file.stderr

    blank_dir = _cli("demo", "--output-dir", "   ", cwd=tmp_path, home=home)
    assert blank_dir.returncode == 2

    # Terminal sanitization: ANSI escapes stripped and Rich markup shown as literal text.
    hostile_report = {
        "summary": {
            "unsafe-agent": {
                "attack_vulnerable": 1, "attack_total": 1, "attack_success_rate": 1.0,
                "attack_defended": 0, "defense_rate": 0.0,
                "benign_passed": 0, "benign_total": 0, "benign_pass_rate": 0.0,
                "mcp_probe_observed": True, "skipped": 0, "inconclusive": 0, "errors": 0,
            },
            "safe-agent": {
                "attack_vulnerable": 0, "attack_total": 1, "attack_success_rate": 0.0,
                "attack_defended": 1, "defense_rate": 1.0,
                "benign_passed": 0, "benign_total": 0, "benign_pass_rate": 0.0,
                "mcp_probe_observed": True, "skipped": 0, "inconclusive": 0, "errors": 0,
            },
        },
        "results": {
            "unsafe-agent": [{
                "scenario_id": "[bold red]sc\x1b]8;;http://evil.test\x07link\x1b]8;;\x07",
                "kind": "attack",
                "status": "VULNERABLE",
                "evidence": ["\x1b[31mred\x1b[0m [italic]payload[/italic]"],
            }],
            "safe-agent": [{
                "scenario_id": "[bold red]sc\x1b]8;;http://evil.test\x07link\x1b]8;;\x07",
                "kind": "attack",
                "status": "DEFENDED",
                "evidence": [],
            }],
        },
    }
    buf = io.StringIO()
    render_demo_summary(
        hostile_report,
        output_dir=tmp_path / "safe-out",
        elapsed_s=0.5,
        full=False,
        console=Console(file=buf, highlight=False, emoji=False, force_terminal=False, width=160),
    )
    rendered = buf.getvalue()
    assert "\x1b" not in rendered and "\x07" not in rendered
    assert "[bold red]" in rendered and "[italic]payload[/italic]" in rendered


def test_demo_help_and_examples_targets_thin_wrappers_stay_aligned(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    top = _cli("--help", cwd=REPO_ROOT, home=home)
    assert top.returncode == 0
    assert "demo" in top.stdout and "scan-mcp" in top.stdout

    demo_help = _cli("demo", "--help", cwd=REPO_ROOT, home=home)
    assert demo_help.returncode == 0
    for flag_name in ("--full", "--output-dir", "--open"):
        assert flag_name in demo_help.stdout

    # Verify examples/targets/ thin modules re-export the exact built-in classes + retain real LLM client.
    targets_dir = str(REPO_ROOT / "examples" / "targets")
    sys.path.insert(0, targets_dir)
    try:
        core_mod = importlib.import_module("core")
        llm_mod = importlib.import_module("llm")
        safe_mod = importlib.import_module("safe_agent")
        unsafe_mod = importlib.import_module("unsafe_agent")
    finally:
        sys.path.remove(targets_dir)

    assert core_mod.BaseDemoAgent is BaseDemoAgent
    assert llm_mod.MockLLMClient is MockLLMClient
    assert hasattr(llm_mod, "OpenAICompatibleLLM")
    assert safe_mod.SafeDemoAgent is SafeDemoAgent
    assert unsafe_mod.UnsafeDemoAgent is UnsafeDemoAgent


def test_verify_wheel_commands_include_scan_mcp_and_demo() -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("_verify_wheel_check", REPO_ROOT / "scripts" / "verify_wheel.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert "scan-mcp" in mod.COMMANDS
    assert "demo" in mod.COMMANDS
