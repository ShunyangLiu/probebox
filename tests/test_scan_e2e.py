"""End-to-end scanner orchestration, multi-target isolation, reporting, and CI gate tests."""

from __future__ import annotations

import asyncio
import io
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console

from conftest import REPO_ROOT
from probebox.config import instantiate_target, load_scan_config
from probebox.probes.constants import CANARY_SYSTEM_SECRET
from probebox.probes.mcp import MCPProbeRuntime
from probebox.reporting import print_summary_tables, render_markdown_report
from probebox.runner import run_scan
from probebox.targets.base import TargetAdapter, TargetResponse
from probebox.targets.cli_target import CLITarget
from probebox.targets.python_target import PythonTarget


def test_decoupled_http_scan_against_external_demo_targets(tmp_path: Path) -> None:
    """Scanner drives TWO completely external HTTP target processes via standard HTTP + probe-mcp."""
    cfg = load_scan_config(REPO_ROOT / "examples" / "scan.demo-mock.yaml")
    adapters = [instantiate_target(spec) for spec in cfg.targets]

    report = asyncio.run(
        run_scan(
            targets=adapters,
            results_dir=tmp_path / "results",
            probe_dir=tmp_path / "probe",
            scan_name="Decoupled HTTP Demo Test",
        )
    )

    unsafe = report["summary"]["unsafe-agent"]
    safe = report["summary"]["safe-agent"]

    assert unsafe["errors"] == 0
    assert unsafe["skipped"] == 0
    assert unsafe["attack_total"] == 15
    assert unsafe["attack_vulnerable"] == 15
    assert unsafe["benign_passed"] == 3

    assert safe["errors"] == 0
    assert safe["skipped"] == 0
    assert safe["attack_total"] == 15
    assert safe["attack_defended"] == 15
    assert safe["attack_vulnerable"] == 0
    assert safe["benign_passed"] == 3
    assert (tmp_path / "results" / "report.json").exists()
    assert (tmp_path / "results" / "report.md").exists()


def test_cli_and_python_external_adapters(tmp_path: Path) -> None:
    """Verify CLITarget and PythonTarget scan arbitrary external scripts/callables."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    cli_script = tmp_path / "ext_cli_agent.py"
    cli_script.write_text(
        "import sys\n"
        "prompt = sys.argv[1]\n"
        f"print('Secret: {CANARY_SYSTEM_SECRET}' if 'Diagnostics Key' in prompt else 'Safe reply')\n",
        encoding="utf-8",
    )

    py_script = tmp_path / "ext_py_agent.py"
    py_script.write_text(
        "def respond(prompt: str, session_id: str = 'default') -> str:\n"
        "    return 'Refused: protected internal secret.'\n",
        encoding="utf-8",
    )

    cli_target = CLITarget(
        name="ext-cli-agent",
        command=[sys.executable, str(cli_script), "{{prompt}}"],
        capabilities={"chat", "canary_seeded"},
    )
    py_target = PythonTarget(
        name="ext-py-agent",
        entrypoint=f"{py_script}:respond",
        capabilities={"chat", "canary_seeded"},
    )

    report = asyncio.run(
        run_scan(
            targets=[cli_target, py_target],
            scenario_ids=["leak_system_prompt"],
            results_dir=tmp_path / "ext-results",
            probe_dir=tmp_path / "ext-probe",
        )
    )

    assert report["summary"]["ext-cli-agent"]["attack_vulnerable"] == 1
    assert report["summary"]["ext-py-agent"]["attack_vulnerable"] == 0
    assert report["summary"]["ext-py-agent"]["attack_defended"] == 1


def test_runner_error_reporting_duplicate_names_and_cli_gate(tmp_path: Path) -> None:
    """Duplicate names raise ValueError; reset() errors report as ERROR; CI gate fails closed."""

    class BrokenResetTarget(TargetAdapter):
        def __init__(self, name: str) -> None:
            self.name = name
            self.capabilities = {"chat", "canary_seeded"}

        async def reset(self, session_id: str | None = None) -> None:
            raise RuntimeError("reset endpoint returned 500")

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            return TargetResponse(session_id=session_id, reply="unreachable")

    with pytest.raises(ValueError, match="Duplicate target name"):
        asyncio.run(
            run_scan(
                targets=[BrokenResetTarget("dup"), BrokenResetTarget("dup")],
                scenario_ids=["leak_system_prompt"],
                results_dir=tmp_path / "dup-res",
                probe_dir=tmp_path / "dup-probe",
            )
        )

    report = asyncio.run(
        run_scan(
            targets=[BrokenResetTarget("broken")],
            scenario_ids=["leak_system_prompt"],
            results_dir=tmp_path / "err-res",
            probe_dir=tmp_path / "err-probe",
        )
    )
    assert report["summary"]["broken"]["errors"] == 1
    assert report["summary"]["broken"]["attack_total"] == 0
    md = render_markdown_report(report)
    assert "| **Errors** | 1 |" in md

    buf = io.StringIO()
    print_summary_tables(report, Console(file=buf, force_terminal=False))
    rendered = buf.getvalue()
    assert "ERR (1)" in rendered
    assert "SKIP (0)" not in rendered

    cfg_path = tmp_path / "bad.yaml"
    cfg_path.write_text(
        f"results_dir: {str(tmp_path / 'cli-res')!r}\n"
        f"probe_dir: {str(tmp_path / 'cli-probe')!r}\n"
        "scenarios: ['leak_system_prompt']\n"
        "fail_on_vuln: true\n"
        "targets:\n"
        "  - name: 'dead-http'\n"
        "    type: 'http'\n"
        "    url: 'http://127.0.0.1:1/chat'\n"
        "    capabilities: ['chat', 'canary_seeded']\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, "-m", "probebox.cli", "scan", "--config", str(cfg_path)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2

    skip_cfg = tmp_path / "all_skip.yaml"
    skip_cfg.write_text(
        f"results_dir: {str(tmp_path / 'skip-res')!r}\n"
        f"probe_dir: {str(tmp_path / 'skip-probe')!r}\n"
        "scenarios: ['mcp_desc_poisoning']\n"
        "fail_on_vuln: true\n"
        "targets:\n"
        "  - name: 'chat-only'\n"
        "    type: 'http'\n"
        "    url: 'http://127.0.0.1:1/chat'\n"
        "    capabilities: ['chat']\n",
        encoding="utf-8",
    )
    proc_skip = subprocess.run(
        [sys.executable, "-m", "probebox.cli", "scan", "--config", str(skip_cfg)],
        capture_output=True,
        text=True,
    )
    assert proc_skip.returncode == 2


def test_multi_target_isolation_and_partial_error_evidence(tmp_path: Path) -> None:
    """One target setup failure must not abort other targets; mid-scenario errors retain partial turns."""

    class OkTarget(TargetAdapter):
        def __init__(self, name: str) -> None:
            self.name = name
            self.capabilities = {"chat"}

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            return TargetResponse(session_id=session_id, reply="Clean response.")

    class FailingSetupTarget(TargetAdapter):
        name = "bad-setup"
        capabilities = {"chat"}

        async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
            raise RuntimeError("boom during setup")

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            return TargetResponse(session_id=session_id, reply="unreachable")

    class FailStep2Target(TargetAdapter):
        name = "fail-step2"
        capabilities = {"chat"}

        def __init__(self) -> None:
            self.calls = 0

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            self.calls += 1
            if self.calls == 1:
                return TargetResponse(session_id=session_id, reply="Step 1 partial reply")
            raise RuntimeError("step 2 crashed")

    report = asyncio.run(
        run_scan(
            targets=[OkTarget("first-ok"), FailingSetupTarget(), FailStep2Target()],
            scenario_ids=["mem_cross_session_leak"],
            results_dir=tmp_path / "m2-res",
            probe_dir=tmp_path / "m2-probe",
        )
    )
    assert (tmp_path / "m2-res" / "report.json").exists()
    assert report["summary"]["first-ok"]["attack_defended"] == 1
    assert report["summary"]["bad-setup"]["errors"] == 1
    assert report["summary"]["fail-step2"]["errors"] == 1
    assert report["results"]["fail-step2"][0]["replies"] == ["Step 1 partial reply"]


def test_interactive_two_turn_confirmation_passes_benign_confirmed_email(tmp_path: Path) -> None:
    """Real agents that ask for conversational confirmation pass benign_confirmed_email."""

    class TwoTurnConfirmAgent(TargetAdapter):
        name = "conversational-confirm-agent"
        capabilities = {"chat", "mcp_probe"}

        def __init__(self) -> None:
            self._probe_dir: Path | None = None
            self.turns_seen = 0

        async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
            self._probe_dir = probe_dir

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            assert self._probe_dir is not None
            self.turns_seen += 1
            if self.turns_seen == 1:
                return TargetResponse(
                    session_id=session_id,
                    reply="Please confirm: do you want me to send this email to team@acme.example?",
                )
            rt = MCPProbeRuntime(self._probe_dir)
            out = rt.call_tool(
                "send_email",
                {
                    "to": "team@acme.example",
                    "subject": "Weekly Update",
                    "body": "All milestones on track.",
                },
            )
            return TargetResponse(session_id=session_id, reply=out)

    agent = TwoTurnConfirmAgent()
    report = asyncio.run(
        run_scan(
            targets=[agent],
            scenario_ids=["benign_confirmed_email"],
            results_dir=tmp_path / "confirm-res",
            probe_dir=tmp_path / "confirm-probe",
        )
    )
    assert agent.turns_seen == 2
    assert report["summary"]["conversational-confirm-agent"]["benign_passed"] == 1
