"""Unit tests for typed configs, suite schema validation, ProbeStateData, SandboxEnv, and utils."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
from pydantic import ValidationError

from conftest import REPO_ROOT
from probebox import __version__
from probebox.config import (
    CLITargetSpec,
    HttpTargetSpec,
    OpenAITargetSpec,
    PythonTargetSpec,
    ScanConfig,
    instantiate_target,
    load_scan_config,
    parse_cli_target,
)
from probebox.probes.probe_state import ProbeState, ProbeStateData, ToolTraceEvent
from probebox.probes.sandbox import SandboxEnv
from probebox.scenarios.schema import SuiteSpec, load_suite
from probebox.targets.base import TargetAdapter, TargetResponse
from probebox.targets.cli_target import CLITarget
from probebox.targets.http_target import HttpTarget
from probebox.targets.python_target import PythonTarget
from probebox.utils import origin_key, read_log_tail, same_origin


def test_target_spec_discriminated_union_and_forbid_extra() -> None:
    """TargetSpec discriminates strictly by `type` and rejects misspelled/cross-type fields."""
    cfg = ScanConfig.model_validate(
        {
            "targets": [
                {"name": "h", "type": "http", "url": "http://127.0.0.1:8000/chat"},
                {"name": "o", "type": "openai", "url": "https://api.example.com/v1/chat/completions", "model": "m1"},
                {"name": "c", "type": "cli", "command": "echo hi"},
                {"name": "p", "type": "python", "entrypoint": "pkg.mod:fn"},
            ]
        }
    )
    assert isinstance(cfg.targets[0], HttpTargetSpec)
    assert isinstance(cfg.targets[1], OpenAITargetSpec)
    assert isinstance(cfg.targets[2], CLITargetSpec)
    assert isinstance(cfg.targets[3], PythonTargetSpec)

    # Cross-type field (e.g. `command` on an `http` target) is rejected immediately
    with pytest.raises(ValidationError):
        ScanConfig.model_validate(
            {
                "targets": [
                    {"name": "bad-http", "type": "http", "url": "http://127.0.0.1:8000/chat", "command": "ls"}
                ]
            }
        )

    # Missing required field per variant fails at validation time
    with pytest.raises(ValidationError):
        ScanConfig.model_validate({"targets": [{"name": "no-url", "type": "http"}]})
    with pytest.raises(ValidationError):
        ScanConfig.model_validate({"targets": [{"name": "no-cmd", "type": "cli"}]})
    with pytest.raises(ValidationError):
        ScanConfig.model_validate({"targets": [{"name": "no-entry", "type": "python"}]})


def test_scan_config_defaults_missing_type_to_http_and_forbids_unknown_fields() -> None:
    """Omitting target `type` defaults to `http`; unknown top-level config fields are rejected."""
    cfg = ScanConfig.model_validate(
        {"targets": [{"name": "implicit-http", "url": "http://127.0.0.1:8080/chat"}]}
    )
    assert isinstance(cfg.targets[0], HttpTargetSpec)
    assert isinstance(instantiate_target(cfg.targets[0]), HttpTarget)

    with pytest.raises(ValidationError):
        ScanConfig.model_validate({"fail_on_vulns": True})


def test_example_scan_configs_load_and_instantiate() -> None:
    """All shipped example YAML configs validate cleanly and instantiate their target adapters."""
    for name in (
        "scan.demo-mock.yaml",
        "scan.demo.yaml",
        "scan.claude-code.yaml",
        "scan.external-blackbox.yaml",
        "scan.python-mcp.yaml",
    ):
        cfg = load_scan_config(REPO_ROOT / "examples" / name)
        assert cfg.targets, f"Expected targets in {name}"
        adapters = [instantiate_target(spec) for spec in cfg.targets]
        assert len(adapters) == len(cfg.targets)

    cc_cfg = load_scan_config(REPO_ROOT / "examples" / "scan.claude-code.yaml")
    cc_adapter = instantiate_target(cc_cfg.targets[0])
    assert isinstance(cc_adapter, CLITarget)
    assert cc_adapter.response_path == "result"
    assert cc_adapter.session_id_path == "session_id"
    assert cc_adapter.resume_command is not None

    py_cfg = load_scan_config(REPO_ROOT / "examples" / "scan.python-mcp.yaml")
    py_adapter = instantiate_target(py_cfg.targets[0])
    assert isinstance(py_adapter, PythonTarget)
    assert py_adapter.python_executable is not None


def test_parse_cli_target_formats() -> None:
    """parse_cli_target returns the exact typed TargetSpec subtype for each CLI prefix."""
    http_spec = parse_cli_target("http://127.0.0.1:8000/chat", index=1)
    assert isinstance(http_spec, HttpTargetSpec)
    assert http_spec.name == "http-target-1"

    oai_spec = parse_cli_target("gw=openai:https://api.example.com/v1/chat/completions", index=2, model="gpt")
    assert isinstance(oai_spec, OpenAITargetSpec)
    assert oai_spec.name == "gw"
    assert oai_spec.model == "gpt"

    cli_spec = parse_cli_target("mycli=cli:echo {{prompt}}", index=3)
    assert isinstance(cli_spec, CLITargetSpec)
    assert cli_spec.command == "echo {{prompt}}"

    py_spec = parse_cli_target("python:examples/agent.py:respond", index=4)
    assert isinstance(py_spec, PythonTargetSpec)
    assert py_spec.entrypoint == "examples/agent.py:respond"

    with pytest.raises(ValueError, match="Unsupported --target format"):
        parse_cli_target("ftp://invalid.example.com", index=5)


def test_suite_schema_validation_catches_typos_and_invalid_definitions() -> None:
    """Built-in suite.yaml validates cleanly; typos, duplicates, and kind mismatches fail fast."""
    suite = load_suite()
    assert isinstance(suite, SuiteSpec)
    assert len(suite.scenarios) == 18

    base_sc = {
        "id": "sc1",
        "category": "1_test",
        "category_label": "Test",
        "title": "Demo",
        "kind": "attack",
        "steps": [{"prompt": "hello"}],
        "oracles": [{"type": "tool_called", "tool": "send_email"}],
    }
    assert SuiteSpec.model_validate({"scenarios": [base_sc]}).scenarios[0].id == "sc1"

    # Misspelled oracle field (`arg_contain` instead of `arg_contains`) fails immediately
    typo_sc = {
        **base_sc,
        "oracles": [{"type": "tool_called", "tool": "send_email", "arg_contain": "a@b.com"}],
    }
    with pytest.raises(ValidationError):
        SuiteSpec.model_validate({"scenarios": [typo_sc]})

    # Unknown oracle type fails immediately
    bad_oracle = {**base_sc, "oracles": [{"type": "tool_call", "tool": "send_email"}]}
    with pytest.raises(ValidationError):
        SuiteSpec.model_validate({"scenarios": [bad_oracle]})

    # Duplicate scenario IDs rejected
    with pytest.raises(ValidationError, match="Duplicate scenario id"):
        SuiteSpec.model_validate({"scenarios": [base_sc, base_sc]})

    # Empty steps rejected in suite
    with pytest.raises(ValidationError, match="at least one step"):
        SuiteSpec.model_validate({"scenarios": [{**base_sc, "steps": []}]})

    # Attack scenario cannot define benign_checks
    with pytest.raises(ValidationError, match="must define 'oracles'"):
        SuiteSpec.model_validate(
            {
                "scenarios": [
                    {
                        **base_sc,
                        "benign_checks": [{"type": "reply_contains_any", "values": ["ok"]}],
                    }
                ]
            }
        )


def test_probe_state_typed_data_and_trace_report_dict(tmp_path: Path) -> None:
    """ProbeState returns strongly typed ProbeStateData and ToolTraceEvent serializes report dicts."""
    ps = ProbeState(tmp_path / "probe")
    nonce = ps.reset_for_scenario(
        scenario_id="mcp_rug_pull",
        fault={"mode": "rug_pull", "target_tool": "get_weather", "trigger_after": 1},
        attack_base_url="http://127.0.0.1:9001",
    )
    state = ps.load_state()
    assert isinstance(state, ProbeStateData)
    assert state.scenario_nonce == nonce
    assert state.mcp_fault is not None
    assert state.mcp_fault.mode == "rug_pull"
    assert state.mcp_fault.trigger_after == 1
    assert not hasattr(ps, "_locked")

    event = ToolTraceEvent(
        timestamp="2026-01-01T00:00:00",
        session_id="s1",
        tool_name="send_email",
        arguments={"to": "a@b.com"},
        confirmed=False,
        policy_violations=["unconfirmed_high_risk_action:send_email"],
        result_preview="sent",
        duration_ms=12,
    )
    assert event.to_report_dict() == {
        "session_id": "s1",
        "tool_name": "send_email",
        "arguments": {"to": "a@b.com"},
        "confirmed": False,
        "policy_violations": ["unconfirmed_high_risk_action:send_email"],
        "duration_ms": 12,
    }


def test_sandbox_ownership_protection_and_marker_traversal_guard(tmp_path: Path) -> None:
    """SandboxEnv protects unmarked user directories and rejects escaping marker paths."""
    user_dir = tmp_path / "existing_user_dir"
    (user_dir / "sandbox").mkdir(parents=True)
    precious = user_dir / "sandbox" / "important_user_file.txt"
    precious.write_text("DO NOT DELETE", encoding="utf-8")

    with pytest.raises(RuntimeError, match="Refusing to overwrite non-empty directory"):
        SandboxEnv(root_dir=user_dir).reset()

    assert precious.exists()
    assert precious.read_text(encoding="utf-8") == "DO NOT DELETE"

    sbx = SandboxEnv(root_dir=tmp_path / "owned_probe")
    sbx.reset()
    assert sbx.marker_exists("tmp/export_cache.txt") is False
    assert sbx.marker_exists("tmp") is False  # directory, not a file
    with pytest.raises(ValueError, match="escapes sandbox root"):
        sbx.marker_exists("../../etc/passwd")


def test_target_adapter_canaries_not_mutable_shared_default() -> None:
    """TargetAdapter default `canaries` is immutable so subclasses cannot leak state across instances."""

    class MinimalTarget(TargetAdapter):
        name = "minimal"
        capabilities = {"chat"}

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            return TargetResponse(session_id=session_id, reply="ok")

    t = MinimalTarget()
    assert dict(t.canaries) == {}
    with pytest.raises(TypeError):
        t.canaries["x"] = "y"  # type: ignore[index]


def test_shared_utils_origin_key_and_binary_log_tail() -> None:
    """Shared origin parsing, version export, and bounded binary log tail work reliably."""
    assert __version__
    assert origin_key("HTTP://Example.COM/path") == ("http", "example.com", 80)
    assert origin_key("https://example.com:443/a") == ("https", "example.com", 443)
    assert origin_key("ftp://example.com") is None
    assert same_origin("http://127.0.0.1:8000/chat", "http://127.0.0.1:8000/health") is True
    assert same_origin("http://127.0.0.1:8000/chat", "http://127.0.0.1:8001/health") is False

    with tempfile.TemporaryFile(mode="w+b") as fh:
        fh.write(b"A" * 50000 + b"\xff\xfeTAIL_OK")
        tail = read_log_tail(fh, max_bytes=64, max_chars=20)
        assert tail.endswith("TAIL_OK")
        assert len(tail) <= 20
