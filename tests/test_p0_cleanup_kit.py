"""The P0 engineering clean-up: `probebox.contracts` behind a stable facade, one shared MCP-config reader
behind the four Python adapters, and the distribution kit — a composite GitHub Action and two pre-commit
hooks.

The action and the hooks are tested as the files they are: the input whitelist, the env-only inputs and
the argv assembly are properties of the YAML, and the two POSIX-only tests run the extracted scripts
against a stub `probebox` to show the argv and the exit code they really produce.
"""

from __future__ import annotations

import ast
import importlib
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from conftest import REPO_ROOT

ADAPTERS = REPO_ROOT / "examples" / "adapters"
ACTION_PATH = REPO_ROOT / "action.yml"
HOOKS_PATH = REPO_ROOT / ".pre-commit-hooks.yaml"
ADAPTER_NAMES = ("langgraph_mcp_adapter", "autogen_mcp_adapter", "crewai_mcp_adapter", "openai_cs_adapter")


def _yaml(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _action_step(action: dict[str, Any], name: str) -> dict[str, Any]:
    return next(step for step in action["runs"]["steps"] if step.get("name") == name)


def _action_runner() -> str:
    """The program the `Run ProbeBox` step feeds to Python, exactly as the runner gives it to an interpreter."""
    run = _action_step(_yaml(ACTION_PATH), "Run ProbeBox")["run"]
    start = run.index("python - <<'PY'\n") + len("python - <<'PY'\n")
    return run[start:].rsplit("\nPY", 1)[0]


def _stub_probebox(tmp_path: Path) -> tuple[dict[str, str], Path]:
    """A `probebox` first on `PATH` that records its argv and exits with `$STUB_EXIT` (0 when unset)."""
    directory = tmp_path / "bin"
    directory.mkdir()
    binary = directory / "probebox"
    binary.write_text('#!/bin/sh\nprintf "%s\\n" "$@" >> "$STUB_LOG"\nexit "${STUB_EXIT:-0}"\n', encoding="utf-8")
    binary.chmod(0o755)
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    return {"PATH": str(directory) + os.pathsep + os.environ["PATH"], "STUB_LOG": str(log)}, log


def _logged(log: Path) -> list[str]:
    return [line for line in log.read_text(encoding="utf-8").splitlines() if line]


def _run_stdin(program: str, env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-"], input=program, text=True, capture_output=True, env=env, cwd=cwd, check=False,
    )


# --------------------------------------------------------------------------- contracts


def test_contracts_facade_keeps_every_public_symbol_and_its_definition() -> None:
    """`probebox.contracts` re-exports the split modules' objects themselves, not copies of them."""
    import probebox._contracts_findings as findings
    import probebox._contracts_models as models
    import probebox.contracts as contracts

    expected = {
        "REPORT_SCHEMA_VERSION", "EXIT_OK", "EXIT_FINDING", "EXIT_ERROR", "EXIT_BUDGET_EXCEEDED",
        "ReportType", "EvidenceLevel", "FindingSource", "FindingChannel", "IncidentalChannel", "SeverityLevel",
        "HIGH_RISK_INCIDENTAL_CHANNELS", "INCIDENTAL_CHANNEL_RANK", "INCIDENTAL_CHANNEL_SEVERITY",
        "FindingLocation", "Finding", "IncidentalFinding", "make_finding_id", "normalize_incidental_finding",
        "count_incidental_by_channel", "build_dynamic_scan_findings", "build_proxy_audit_findings",
        "validate_and_normalize_outcome_record", "normalize_report_dict", "load_and_normalize_report",
    }
    assert expected <= set(contracts.__all__)
    for name in expected:
        assert getattr(contracts, name) is not None, name
    assert contracts.Finding is models.Finding
    assert contracts.FindingLocation is models.FindingLocation
    assert contracts.IncidentalFinding is models.IncidentalFinding
    assert contracts.make_finding_id is models.make_finding_id
    assert contracts.normalize_incidental_finding is findings.normalize_incidental_finding
    assert contracts.build_proxy_audit_findings is findings.build_proxy_audit_findings
    # The models keep their fields, so a report written before the split still validates.
    assert list(models.Finding.model_fields) == [
        "finding_id", "rule_id", "source", "evidence_level", "severity", "title", "summary", "owasp_asi",
        "channel", "location", "evidence", "metadata",
    ]


def test_contracts_files_stay_within_the_module_size_budget() -> None:
    for path in [REPO_ROOT / "src" / "probebox" / "contracts.py", *sorted(
        (REPO_ROOT / "src" / "probebox").glob("_contracts_*.py")
    )]:
        assert len(path.read_text(encoding="utf-8").splitlines()) <= 450, path


# --------------------------------------------------------------------------- adapters


def test_all_four_adapters_share_the_one_mcp_config_reader() -> None:
    """Each adapter imports `load_servers` from `_mcp_common` and defines no loader of its own."""
    for name in ADAPTER_NAMES:
        tree = ast.parse((ADAPTERS / f"{name}.py").read_text(encoding="utf-8"))
        imports = [node for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        assert any(
            node.module == "_mcp_common" and [item.name for item in node.names] == ["load_servers"]
            for node in imports
        ), name
        definitions = [node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
        assert "_load_servers" not in definitions, name
        source = (ADAPTERS / f"{name}.py").read_text(encoding="utf-8")
        assert "load_servers(self.mcp_config_path)" in source, name


def test_shared_loader_returns_every_server_in_file_order(tmp_path: Path) -> None:
    config = tmp_path / "mcp_config.json"
    config.write_text(
        '{"mcpServers": {"probebox": {"command": "python", "args": ["a"]},'
        ' "probebox_shadow": {"command": "python", "args": ["--role", "shadow"]}}}',
        encoding="utf-8",
    )
    sys.path.insert(0, str(ADAPTERS))
    try:
        common = importlib.import_module("_mcp_common")
    finally:
        sys.path.remove(str(ADAPTERS))
    servers = common.load_servers(str(config))
    assert list(servers) == ["probebox", "probebox_shadow"]
    assert servers["probebox_shadow"]["args"] == ["--role", "shadow"]

    from test_adapters_hardening import _load_adapter_module

    crewai = _load_adapter_module("crewai_mcp_adapter.py")
    assert crewai.load_servers is common.load_servers


# --------------------------------------------------------------------------- action.yml


def test_action_yml_declares_the_contract_and_never_interpolates_inputs() -> None:
    action = _yaml(ACTION_PATH)
    assert action["runs"]["using"] == "composite"
    assert set(action["inputs"]) == {"command", "args", "python-version", "probebox-version"}
    assert action["inputs"]["python-version"]["default"] == "3.12"
    assert action["inputs"]["probebox-version"]["default"] == ""
    assert action["inputs"]["command"]["required"] is True

    for step in action["runs"]["steps"]:
        script = step.get("run", "")
        assert "${{ inputs." not in script, step.get("name")
        assert "${{ github." not in script, step.get("name")
    passed = {key for step in action["runs"]["steps"] for key in step.get("env", {})}
    assert {"PROBEBOX_COMMAND", "PROBEBOX_ARGS", "PROBEBOX_ACTION_PATH", "PROBEBOX_VERSION"} <= passed


def test_action_runner_whitelists_the_command_and_assembles_argv() -> None:
    runner = _action_runner()
    line = next(item for item in runner.splitlines() if "ALLOWED_COMMANDS =" in item)
    assert ast.literal_eval(line.split("=", 1)[1].strip()) == ("discover", "scan-skill", "scan", "check-target")
    assert "shlex.split(" in runner
    assert "subprocess.run(argv" in runner
    assert "shell=True" not in runner


@pytest.mark.skipif(sys.platform == "win32", reason="the stub command is a POSIX shell script")
def test_action_runner_runs_the_command_without_a_shell(tmp_path: Path) -> None:
    stub_env, log = _stub_probebox(tmp_path)
    runner = _action_runner()
    env = {**os.environ, **stub_env, "PROBEBOX_COMMAND": "scan-skill",
           "PROBEBOX_ARGS": "--fail-on high \"my dir\" --x; touch pwned"}

    completed = _run_stdin(runner, env, tmp_path)
    assert completed.returncode == 0, completed.stderr
    assert _logged(log) == ["scan-skill", "--fail-on", "high", "my dir", "--x;", "touch", "pwned"]
    assert not (tmp_path / "pwned").exists()

    refused = _run_stdin(runner, {**env, "PROBEBOX_COMMAND": "rm"}, tmp_path)
    assert refused.returncode == 2
    assert "Unsupported command" in refused.stdout
    assert len(_logged(log)) == 7

    failing = _run_stdin(runner, {**env, "STUB_EXIT": "3"}, tmp_path)
    assert failing.returncode == 3


# --------------------------------------------------------------------------- .pre-commit-hooks.yaml


def test_pre_commit_hooks_declare_the_two_offline_hooks() -> None:
    hooks = {hook["id"]: hook for hook in _yaml(HOOKS_PATH)}
    assert set(hooks) == {"probebox-discover", "probebox-scan-skill"}

    discover = hooks["probebox-discover"]
    assert discover["language"] == "python"
    assert discover["pass_filenames"] is False
    assert discover["always_run"] is True
    assert shlex.split(discover["entry"]) == [
        "probebox", "discover", "--no-home", "--no-system", "--no-extensions", "--fail-on", "high",
    ]

    skill = hooks["probebox-scan-skill"]
    assert skill["language"] == "python"
    assert skill["require_serial"] is True
    assert re.search(skill["files"], "skills/demo/SKILL.md") is not None
    assert re.search(skill["files"], "skills/demo/SKILL.md.bak") is None
    assert re.search(skill["files"], "skills/demo/README.md") is None
    argv = shlex.split(skill["entry"])
    assert argv[:2] == ["python", "-c"]
    assert "scan-skill" in argv[2] and "--fail-on" in argv[2]
    assert "shell=True" not in skill["entry"]


@pytest.mark.skipif(sys.platform == "win32", reason="the stub command is a POSIX shell script")
def test_scan_skill_hook_scans_the_directory_of_each_changed_manifest(tmp_path: Path) -> None:
    stub_env, log = _stub_probebox(tmp_path)
    env = {**os.environ, **stub_env}
    for name in ("alpha", "beta"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "SKILL.md").write_text("---\nname: " + name + "\n---\n", encoding="utf-8")
    skill = next(hook for hook in _yaml(HOOKS_PATH) if hook["id"] == "probebox-scan-skill")

    completed = subprocess.run(
        [*shlex.split(skill["entry"]), str(tmp_path / "alpha" / "SKILL.md"), str(tmp_path / "beta" / "SKILL.md")],
        env=env, check=False,
    )
    assert completed.returncode == 0
    assert _logged(log) == [
        "scan-skill", str(tmp_path / "alpha"), "--fail-on", "high",
        "scan-skill", str(tmp_path / "beta"), "--fail-on", "high",
    ]

    failing = subprocess.run(
        [*shlex.split(skill["entry"]), str(tmp_path / "alpha" / "SKILL.md")],
        env={**env, "STUB_EXIT": "1"}, check=False,
    )
    assert failing.returncode == 1
