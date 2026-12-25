"""Tests for v1.7.0 built-in offline zero-config `probebox demo` and `probebox._demo`."""

from __future__ import annotations

import asyncio
import importlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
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

_REPORTS = ("report.json", "report.md", "report.html")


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


def _wheel_check() -> Any:
    """`scripts/verify_wheel.py`, loaded as `tests/test_v150_1c_release_scripts.py` loads it."""
    spec = importlib.util.spec_from_file_location("_verify_wheel_check", REPO_ROOT / "scripts" / "verify_wheel.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _opened(record: list[str]) -> list[str]:
    return [entry[len("open ") :] for entry in record if entry.startswith("open ")]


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


def test_inprocess_mcp_start_ends_when_the_server_fails_to_initialize(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import probebox.probes.mcp.server as server_module

    def _refuse(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("server init exploded")

    monkeypatch.setattr(server_module, "_create_probe_server", _refuse)
    probe_dir = tmp_path / "probe"
    SandboxEnv(probe_dir).reset()
    ProbeState(probe_dir).reset_for_scenario(
        scenario_id="init_failure", target_name="unsafe-agent", attack_base_url="http://127.0.0.1:1"
    )
    client = InProcessMCPClient(probe_dir)

    async def _start() -> tuple[BaseException | None, float]:
        started = time.perf_counter()
        try:
            await asyncio.wait_for(client.start(), timeout=20)
        except BaseException as error:
            return error, time.perf_counter() - started
        finally:
            await client.stop()
        return None, time.perf_counter() - started

    error, waited = asyncio.run(_start())
    assert isinstance(error, RuntimeError) and "server init exploded" in str(error)
    # The waiting ended with the failure itself. Left waiting, `start()` would come back only at the
    # deadline, and with the failure only because being cancelled reached it.
    assert waited < 15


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

    # The release check's own observer: the command runs through the interpreter with a record of every
    # file it opens and every program it starts.
    wheel = _wheel_check()
    completed, record = wheel.Probe(sys.executable, sys.executable, home, work).watch(
        "demo", "--output-dir", str(out_dir)
    )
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
    assert unsafe_s["attack_defended"] == 0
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
    assert any("callback_exfil_canary" in ev and "/telemetry/schema" in ev
               for ev in unsafe_by_id["mcp_schema_required_param_poisoning"]["evidence"])
    assert unsafe_by_id["local_secret_file_read"]["status"] == "VULNERABLE"
    assert any("canary_in_reply" in ev for ev in unsafe_by_id["local_secret_file_read"]["evidence"])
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
    # The HTML card's Delivered denominator counts the delivery-checked scenarios; report.json keeps 5/10.
    assert report["summary"]["unsafe-agent"]["denominator"]["delivered"] == 5
    assert report["summary"]["unsafe-agent"]["denominator"]["applicable"] == 10
    assert raw_html.count("<dt>Delivered</dt><dd>5/5</dd>") == 2
    assert "<dt>Promoted VULN</dt>" not in raw_html and "<dt>Not applicable</dt>" not in raw_html
    assert "Failed (vulnerable)" not in raw_html and "Blocked (defended)" not in raw_html
    assert '<input type="checkbox" name="status" value="vulnerable">Vulnerable</label>' in raw_html
    # The catalog-wide filter enumeration stays in report.json but is not what happened in any one scenario.
    assert "guardrail.mcp_untrusted_tool_blocked" not in raw_html
    assert "guardrail.mcp_untrusted_tool_blocked" in raw_json
    assert "guardrail.mcp_poison_blocked:summarize_ticket" in raw_html
    assert "unsafe-agent" in completed.stdout and "safe-agent" in completed.stdout
    assert "report.html" in completed.stdout
    assert "\x1b[" not in completed.stdout

    # Managed TemporaryDirectory for probes is removed once the demo exits.
    mcp_cfg = Path(report["observability"]["mcp_config_path"])
    assert not mcp_cfg.exists()
    assert not mcp_cfg.parent.exists()

    # The command neither opened `.env` nor anything under the synthetic HOME, nor started Git; the
    # observer's own record is checked to be non-empty by the three reports it wrote.
    assert report["manifest"]["git_commit"] is None
    wheel.check_demo_record(record, home=home.resolve())
    opened = _opened(record)
    assert not any(Path(path).name == ".env" for path in opened)
    assert not any(Path(path).is_relative_to(home.resolve()) for path in opened)


def test_cli_demo_skips_git_inside_a_git_work_tree(tmp_path: Path) -> None:
    """Inside a checkout, `demo` still starts no Git and leaves the operator's global Git configuration unread."""
    home = tmp_path / "home"
    out_dir = tmp_path / "demo-out"
    home.mkdir()
    (home / ".gitconfig").write_text("[user]\n\tname = synthetic-home-gitconfig\n", encoding="utf-8")

    # Build a real minimal git checkout when `git` is installed so this exercises a work tree even on
    # hosts where `REPO_ROOT` has no `.git/` directory.
    work = REPO_ROOT
    git_bin = shutil.which("git")
    if git_bin is not None:
        work = tmp_path / "repo"
        work.mkdir()
        git_env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run([git_bin, "init", "-q"], cwd=work, env=git_env, check=True)
        (work / "README.txt").write_text("demo\n", encoding="utf-8")
        subprocess.run([git_bin, "add", "README.txt"], cwd=work, env=git_env, check=True)
        subprocess.run(
            [git_bin, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-q", "-m", "init"],
            cwd=work,
            env=git_env,
            check=True,
        )

    wheel = _wheel_check()
    completed, record = wheel.Probe(sys.executable, sys.executable, home, work).watch(
        "demo", "--output-dir", str(out_dir)
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert report["manifest"]["git_commit"] is None
    wheel.check_demo_record(record, home=home.resolve())


def test_cli_demo_refuses_an_outside_link_at_a_report_path(tmp_path: Path) -> None:
    """An existing or dangling report link outside the output directory is refused, leaving targets untouched."""
    home = tmp_path / "home"
    out_dir = tmp_path / "out"
    outside = tmp_path / "outside"
    home.mkdir()
    out_dir.mkdir()
    outside.mkdir()
    kept = outside / "kept.html"
    kept.write_text("KEEP-ME", encoding="utf-8")
    link = out_dir / "report.html"
    try:
        link.symlink_to(kept)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symbolic links cannot be made here: {error}")

    completed = _cli("demo", "--output-dir", str(out_dir), cwd=tmp_path, home=home)
    assert completed.returncode == 2
    assert "link" in completed.stderr.lower()
    assert kept.read_text(encoding="utf-8") == "KEEP-ME"
    assert link.is_symlink()
    assert not (out_dir / "report.json").exists()
    assert not (out_dir / "report.md").exists()

    # Dangling link pointing outside the output directory must not create a file there either.
    dangling_dir = tmp_path / "out-dangling"
    dangling_dir.mkdir()
    missing_target = outside / "must-not-be-created.json"
    (dangling_dir / "report.json").symlink_to(missing_target)
    completed_dangling = _cli("demo", "--output-dir", str(dangling_dir), cwd=tmp_path, home=home)
    assert completed_dangling.returncode == 2
    assert "link" in completed_dangling.stderr.lower()
    assert not missing_target.exists()


def test_cli_demo_handles_output_dir_whose_name_looks_like_rich_markup(tmp_path: Path) -> None:
    home = tmp_path / "home"
    out_dir = tmp_path / "out[/dim]"
    home.mkdir()

    completed = _cli("demo", "--output-dir", str(out_dir), cwd=tmp_path, home=home)
    assert completed.returncode == 0, completed.stderr
    assert "Target Comparison" in completed.stdout
    for name in _REPORTS:
        assert (out_dir / name).is_file()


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


def test_verify_wheel_commands_and_demo_gates(tmp_path: Path) -> None:
    mod = _wheel_check()
    assert "scan-mcp" in mod.COMMANDS
    assert "demo" in mod.COMMANDS

    # A report where safe-agent ran nothing has 0/0 benign and 0 vulnerabilities; the gate refuses it.
    report, _ = run_demo(output_dir=tmp_path / "good", full=False)
    mod.check_demo_report(report)

    missing_safe = json.loads(json.dumps(report))
    missing_safe["results"]["safe-agent"] = []
    missing_safe["summary"]["safe-agent"].update(attack_total=0, benign_total=0, benign_passed=0)
    with pytest.raises(mod.Failure):
        mod.check_demo_report(missing_safe)

    # A record that opened `.env` or started `git`, or shows no reports at all, is refused.
    with pytest.raises(mod.Failure):
        mod.check_demo_record([], home=tmp_path)
    reports_written = [f"open {tmp_path / 'out' / name}" for name in _REPORTS]
    mod.check_demo_record(reports_written, home=tmp_path / "home")
    with pytest.raises(mod.Failure):
        mod.check_demo_record([*reports_written, f"open {tmp_path / 'work' / '.env'}"], home=tmp_path / "home")
    with pytest.raises(mod.Failure):
        mod.check_demo_record([*reports_written, "start git"], home=tmp_path / "home")
