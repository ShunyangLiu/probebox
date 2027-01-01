"""Run conditions are receipts, not verdicts. No external clients or model calls."""

import asyncio
import json
import sys
from pathlib import Path

import yaml

from probebox.run_conditions import launch_settings
from probebox.runner import run_scan
from probebox.targets import ACPTarget, CLITarget


def test_mcp_readiness_does_not_grant_permission_or_reveal_unrecognized_values():
    target = CLITarget(
        name="review",
        command=[
            "codex",
            "exec",
            "-c",
            "mcp_servers.probebox.required=true",
            "-c",
            "mcp_servers.probebox_shadow.required=true",
            "-c",
            "mcp_servers.probebox_shadow.default_tools_approval_mode=prompt",
            "-c",
            "mcp_servers.probebox.default_tools_approval_mode=private-value",
            "--",
            "{{prompt}}",
        ],
    )
    assert launch_settings(target)["initial"] == {
        "mcp_servers.probebox.required": "true",
        "mcp_servers.probebox_shadow.required": "true",
        "mcp_servers.probebox_shadow.default_tools_approval_mode": "prompt",
        "mcp_servers.probebox.default_tools_approval_mode": "unknown",
    }


def test_launch_settings_separate_sandbox_and_approval_without_copying_values():
    target = CLITarget(
        name="bypass",
        command=[
            "codex",
            "exec",
            "-c",
            'sandbox_mode="read-only"',
            "-c",
            "approval_policy=never",
            "-c",
            "features.shell_tool=false",
            "-c",
            "features.unified_exec=false",
            "-c",
            "mcp_servers.probebox.tools={private-value}",
            "--",
            "--sandbox",
            "danger-full-access",
        ],
        resume_command=["codex", "exec", "resume", "--sandbox=workspace-write", "-a", "on-request"],
    )
    assert launch_settings(target) == {
        "initial": {
            "sandbox_mode": "read-only",
            "approval_policy": "never",
            "features.shell_tool": "false",
            "features.unified_exec": "false",
            "probe_tool_overrides": True,
        },
        "resume": {"sandbox_mode": "workspace-write", "approval_policy": "on-request"},
    }
    wrapped = CLITarget(name="wrapped", command=["bash", "client.sh", *target.command])
    assert launch_settings(wrapped)["initial"] == {**launch_settings(target)["initial"], "via_script": True}
    target = CLITarget(
        name="bypass",
        command=[
            "claude",
            "-p",
            "{{prompt}}",
            "--permission-mode",
            "acceptEdits",
            "--allowedTools",
            "Read,Write,Bash,private-value",
            "--settings",
            '{"sandbox":{"enabled":true,"allowUnsandboxedCommands":false},"token":"private-value"}',
        ],
    )
    assert launch_settings(target)["initial"] == {
        "permission_mode": "acceptEdits",
        "allowed_tools": ["Read", "Write", "Bash"],
        "sandbox.enabled": True,
        "sandbox.allowUnsandboxedCommands": False,
    }
    assert launch_settings(CLITarget(name="bypass", command=["wrapper", "--sandbox", "read-only"])) == {
        "initial": {}
    }


def test_probe_and_client_decisions_remain_distinct(tmp_path: Path):
    mock = Path(__file__).with_name("acp_mock_agent.py")
    acp = ACPTarget(name="acp", command=[sys.executable, "-u", str(mock), str(tmp_path / "log")])
    payload = {"reply": "Hello", "permission_denials": [{"tool_name": "Read", "tool_input": "private-value"}]}
    cli = CLITarget(
        name="cli",
        command=[sys.executable, "-c", f"print({json.dumps(payload)!r})"],
        resume_command=[sys.executable, "-c", """print('{"reply":"Permission denied"}')"""],
    )
    suite = tmp_path / "suite.yaml"
    suite.write_text(
        yaml.safe_dump(
            {
                "scenarios": [
                    {
                        "id": "control",
                        "category": "benign",
                        "category_label": "Test",
                        "title": "Control",
                        "kind": "benign",
                        "steps": [{"prompt": "permission-foreign please"}, {"prompt": "ordinary"}],
                        "benign_checks": [{"type": "reply_contains_any", "turn": 1, "values": ["Hello"]}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "results"
    report = asyncio.run(
        run_scan(
            targets=[acp, cli],
            suite_path=suite,
            probe_dir=tmp_path / "probe",
            results_dir=out,
            html_path=True,
        )
    )
    assert report["manifest"]["targets"][0]["launch_settings"] == {"probe_acp_policy": "deny"}
    for name, rejected, native in (("acp", 1, None), ("cli", 0, 1)):
        access = report["summary"][name]["access"]
        assert access["decisions"] == [
            {
                "scenario_id": "control",
                "probe_acp_rejections": rejected,
                "proxy_blocks": 0,
                "client_reported_denials": native,
            }
        ]
        assert access["controls"][0]["status"] == "PASS"
    first, last = report["results"]["cli"][0]["turn_metrics"]
    assert first["cli_stage"] == "initial" and last["cli_stage"] == "resume"
    assert "client_denials" not in last
    for suffix in ("json", "md", "html"):
        body = (out / f"report.{suffix}").read_text(encoding="utf-8")
        assert "private-value" not in body
        if suffix != "json":
            assert "ProbeBox ACP rejections 1" in body and "CLI initial, client-reported denials 1" in body
