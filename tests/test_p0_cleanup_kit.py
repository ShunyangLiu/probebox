"""The P0 engineering clean-up: `probebox.contracts` behind a stable facade, one shared MCP-config reader
behind the four Python adapters, and the distribution kit — a composite GitHub Action and two pre-commit
hooks.

The action and the hooks are tested as the files they are: the input whitelist, the env-only inputs and
the argv assembly are properties of the YAML, and three tests run the extracted programs for real — the
action runner and the Skill hook against a throwaway interpreter whose `probebox.cli` records its argv,
and the discover hook against the installed CLI, from a working copy placed below a synthetic HOME.
"""

from __future__ import annotations

import ast
import importlib
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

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
    start = run.index("python -I - <<'PY'\n") + len("python -I - <<'PY'\n")
    return run[start:].rsplit("\nPY", 1)[0]


def _stub_install(tmp_path: Path) -> tuple[Path, dict[str, str], Path]:
    """A throwaway interpreter whose installed `probebox.cli` records its argv and exits with `$STUB_EXIT`.

    It stands in for an installation: the action runner and the hooks all run the CLI as
    ``<their interpreter> -I -m probebox.cli``, so a stub that only exists in a site-packages directory
    is found exactly where the real package would be, and nowhere else.
    """
    venv = tmp_path / "stub-venv"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True, capture_output=True)
    python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    purelib = subprocess.run(
        [str(python), "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    package = Path(purelib) / "probebox"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "cli.py").write_text(
        "import os, sys\n"
        'with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as log:\n'
        '    log.write("\\n".join(sys.argv[1:]) + "\\n")\n'
        'if os.environ.get("STUB_SUMMARY_LOG"):\n'
        '    open(os.environ["STUB_SUMMARY_LOG"], "a", encoding="utf-8").write('
        'os.environ.get("PROBEBOX_CI_SUMMARY_FILE", "") + "\\n")\n'
        'sys.exit(int(os.environ.get("STUB_EXIT", "0")))\n',
        encoding="utf-8",
    )
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    return python, {"STUB_LOG": str(log)}, log


def _logged(log: Path) -> list[str]:
    return [line for line in log.read_text(encoding="utf-8").splitlines() if line]


def _run_stdin(program: str, env: dict[str, str], cwd: Path, python: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(python), "-I", "-"], input=program, text=True, capture_output=True, env=env, cwd=cwd, check=False,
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
    assert set(action["inputs"]) == {
        "command", "args", "python-version", "probebox-version",
        "github-token", "working-directory", "disable-comment",
    }
    assert action["inputs"]["python-version"]["default"] == "3.12"
    assert action["inputs"]["probebox-version"]["default"] == ""
    assert action["inputs"]["github-token"]["default"] == ""
    assert action["inputs"]["working-directory"]["default"] == ""
    assert action["inputs"]["disable-comment"]["default"] == "false"
    assert action["inputs"]["command"]["required"] is True

    for step in action["runs"]["steps"]:
        script = step.get("run", "")
        assert "${{ inputs." not in script, step.get("name")
        assert "${{ github." not in script, step.get("name")
    passed = {key for step in action["runs"]["steps"] for key in step.get("env", {})}
    assert {"PROBEBOX_COMMAND", "PROBEBOX_ARGS", "PROBEBOX_ACTION_PATH", "PROBEBOX_VERSION"} <= passed
    run_env = _action_step(action, "Run ProbeBox")["env"]
    # The Run step names a fresh summary path per invocation as a step output and gives it to the
    # ProbeBox process alone; the Publish step reads only that path and the step's own outcome.
    assert "PROBEBOX_WORKING_DIRECTORY" in run_env and "PROBEBOX_CI_SUMMARY_FILE" not in run_env
    run = _action_step(action, "Run ProbeBox")["run"]
    assert 'set_output("summary_file", summary_path)' in run and "PROBEBOX_CI_SUMMARY_FILE=summary_path" in run
    publish = _action_step(action, "Publish CI summary")
    assert publish["if"] == "always()" and publish["continue-on-error"] is True
    assert {"PROBEBOX_SUMMARY_FILE", "PROBEBOX_EXIT_CODE", "PROBEBOX_STEP_OUTCOME", "PROBEBOX_DISABLE_COMMENT",
            "PROBEBOX_PR_NUMBER", "PROBEBOX_PR_FROM_FORK", "GITHUB_TOKEN"} <= set(publish["env"])
    assert publish["env"]["PROBEBOX_SUMMARY_FILE"] == "${{ steps.probe_box.outputs.summary_file }}"
    assert publish["env"]["PROBEBOX_STEP_OUTCOME"] == "${{ steps.probe_box.outcome }}"
    assert publish["env"]["PROBEBOX_DEFAULT_GITHUB_TOKEN"] == (
        "${{ inputs.github-token == '' || inputs.github-token == github.token }}"
    )
    assert action["outputs"]["summary_file"]["value"] == "${{ steps.probe_box.outputs.summary_file }}"
    # The token reaches the comment step alone, never the ProbeBox process.
    assert "GITHUB_TOKEN" not in run_env
    assert "scripts/ci_comment.py" in publish["run"]

    # The install and the wrapper run isolated (`-I`): the checked-out repository never joins the
    # import path, so a `pip.py`/`probebox/` in the workspace cannot be imported ahead of the real ones.
    install = _action_step(action, "Install ProbeBox")["run"]
    assert install.count("python -I -m pip install") == 3
    assert _action_step(action, "Run ProbeBox")["run"].startswith("python -I - <<'PY'\n")


def _description_strings(node: Any) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "description" and isinstance(value, str):
                found.append(value)
            else:
                found.extend(_description_strings(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(_description_strings(item))
    return found


def test_action_yml_descriptions_never_hold_github_expressions_or_secrets() -> None:
    """GitHub Actions parses `${{ ... }}` inside every description; a composite action has no `secrets` context.

    A `${{ secrets.GITHUB_TOKEN }}` expression written in a description fails workflow validation with
    "Unrecognized named-value: 'secrets'", so descriptions stay plain text (the token is named as
    `secrets.GITHUB_TOKEN` only), and no `${{ ... }}` expression in the file uses the secrets context.
    """
    action = _yaml(ACTION_PATH)
    descriptions = _description_strings(action)
    assert len(descriptions) >= len(action["inputs"]) + len(action["outputs"]) + 1
    for description in descriptions:
        assert "${{" not in description, description
    source = ACTION_PATH.read_text(encoding="utf-8")
    expressions = re.findall(r"\$\{\{(.*?)\}\}", source, flags=re.DOTALL)
    assert expressions
    for expression in expressions:
        assert not re.search(r"\bsecrets\b", expression), expression


def test_action_runner_whitelists_the_command_and_assembles_argv() -> None:
    runner = _action_runner()
    line = next(item for item in runner.splitlines() if "ALLOWED_COMMANDS =" in item)
    assert ast.literal_eval(line.split("=", 1)[1].strip()) == (
        "discover", "scan-skill", "scan-mcp", "scan", "compare", "check-target"
    )
    # The CLI is the installed module run by this interpreter, never a bare name resolved from PATH.
    assert '"probebox.cli"' in runner and "sys.executable" in runner
    assert "shlex.split(" in runner
    assert "subprocess.run(argv" in runner
    assert "shell=True" not in runner
    # Only the whitelisted subcommand reaches the CI log: the arguments can carry target credentials.
    assert "shlex.join(argv)" not in runner


def test_action_runner_runs_the_command_without_a_shell(tmp_path: Path) -> None:
    python, stub_env, log = _stub_install(tmp_path)
    runner = _action_runner()
    env = {**os.environ, **stub_env, "PROBEBOX_COMMAND": "scan-skill",
           "PROBEBOX_ARGS": "--fail-on high \"my dir\" --x; touch pwned"}
    # A module named `probebox` sitting in the workspace must not be what the runner imports.
    (tmp_path / "probebox").mkdir()
    (tmp_path / "probebox" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "probebox" / "cli.py").write_text(
        "import pathlib; pathlib.Path('shadowed.txt').write_text('ran', encoding='utf-8')\n", encoding="utf-8",
    )

    completed = _run_stdin(runner, env, tmp_path, python)
    assert completed.returncode == 0, completed.stderr
    assert _logged(log) == ["scan-skill", "--fail-on", "high", "my dir", "--x;", "touch", "pwned"]
    assert not (tmp_path / "pwned").exists()
    assert not (tmp_path / "shadowed.txt").exists()
    assert "::group::Running probebox scan-skill" in completed.stdout
    assert "my dir" not in completed.stdout

    refused = _run_stdin(runner, {**env, "PROBEBOX_COMMAND": "rm"}, tmp_path, python)
    assert refused.returncode == 2
    assert "Unsupported command" in refused.stdout
    assert len(_logged(log)) == 7

    failing = _run_stdin(runner, {**env, "STUB_EXIT": "3"}, tmp_path, python)
    assert failing.returncode == 3


def test_action_runner_names_a_fresh_summary_path_and_reports_outputs(tmp_path: Path) -> None:
    python, stub_env, _ = _stub_install(tmp_path)
    runner = _action_runner()
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    outputs = tmp_path / "github-output.txt"
    summary_log = tmp_path / "summaries.log"
    env = {**os.environ, **stub_env, "PROBEBOX_COMMAND": "scan-skill", "PROBEBOX_ARGS": "--fail-on high",
           "GITHUB_OUTPUT": str(outputs), "RUNNER_TEMP": str(runner_temp),
           "STUB_SUMMARY_LOG": str(summary_log)}
    assert _run_stdin(runner, env, tmp_path, python).returncode == 0
    assert _run_stdin(runner, {**env, "STUB_EXIT": "3"}, tmp_path, python).returncode == 3
    lines = outputs.read_text(encoding="utf-8").splitlines()
    summaries = [line.split("=", 1)[1] for line in lines if line.startswith("summary_file=")]
    assert len(summaries) == 2 and summaries[0] != summaries[1]
    assert all(Path(path).parent == runner_temp and Path(path).name.startswith("probebox-ci-summary-")
               for path in summaries)
    assert summaries[0].endswith(".md") and summaries[1].endswith(".md")
    assert [line for line in lines if line.startswith("exit_code=")] == ["exit_code=0", "exit_code=3"]
    assert summary_log.read_text(encoding="utf-8").splitlines() == summaries

    # A refused command names no summary path, so the Publish step can only fall back to a minimal
    # summary: an earlier invocation's file is never pointed at.
    assert _run_stdin(runner, {**env, "PROBEBOX_COMMAND": "rm"}, tmp_path, python).returncode == 2
    assert outputs.read_text(encoding="utf-8").splitlines() == lines
    assert summary_log.read_text(encoding="utf-8").splitlines() == summaries


# --------------------------------------------------------------------------- .pre-commit-hooks.yaml


def test_pre_commit_hooks_declare_the_two_offline_hooks() -> None:
    hooks = {hook["id"]: hook for hook in _yaml(HOOKS_PATH)}
    assert set(hooks) == {"probebox-discover", "probebox-scan-skill"}

    discover = hooks["probebox-discover"]
    assert discover["language"] == "python"
    assert discover["pass_filenames"] is False
    assert discover["always_run"] is True
    argv = shlex.split(discover["entry"])
    assert argv == ["python", "-I", "-m", "probebox.cli", "discover", "--no-home", "--no-system",
                    "--no-extensions", "--fail-on", "high"]
    # No scratch home: --no-home withholds user-scoped configuration and scans a working copy
    # below HOME as a project root by itself.
    assert "HOME" not in discover["entry"] and "tempfile" not in discover["entry"]

    skill = hooks["probebox-scan-skill"]
    assert skill["language"] == "python"
    assert skill["require_serial"] is True
    # Any changed file is a candidate: the static audit also reads a Skill's scripts and text assets.
    assert "files" not in skill
    argv = shlex.split(skill["entry"])
    assert argv[:3] == ["python", "-I", "-c"]
    for token in ("SKILL.md", "'scan-skill'", "'--fail-on'", "'high'", "'probebox.cli'"):
        assert token in argv[3], token
    assert "shell=True" not in skill["entry"]


def test_discover_hook_audits_a_working_copy_below_home(tmp_path: Path) -> None:
    """The hook audits a working copy below HOME as a project root and reads nothing user-scoped under HOME."""
    home = tmp_path / "home"
    project = home / "project"
    project.mkdir(parents=True)
    (project / "AGENTS.md").write_text("# Project rules\n", encoding="utf-8")
    (home / ".claude.json").write_text('{"mcpServers": {"home-server": {"command": "npx"}}}\n', encoding="utf-8")
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}

    direct = subprocess.run(
        [sys.executable, "-I", "-m", "probebox.cli", "discover", "--no-home", "--no-system",
         "--no-extensions", "--fail-on", "high"],
        cwd=project, env=env, text=True, capture_output=True, check=False,
    )
    assert direct.returncode == 0, direct.stderr
    report = json.loads(direct.stdout)
    assert report["scope"]["home"] == "withheld" and report["mcp_servers"] == []
    assert "home-server" not in direct.stdout

    entry = next(hook for hook in _yaml(HOOKS_PATH) if hook["id"] == "probebox-discover")["entry"]
    assert "tempfile" not in entry and "HOME" not in entry
    argv = shlex.split(entry)
    argv[0] = sys.executable
    audited = subprocess.run(argv, cwd=project, env=env, text=True, capture_output=True, check=False)
    assert audited.returncode == 0, audited.stderr


def test_scan_skill_hook_scans_the_directory_of_each_changed_file(tmp_path: Path) -> None:
    python, stub_env, log = _stub_install(tmp_path)
    env = {**os.environ, **stub_env}
    for name in ("alpha", "beta"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "SKILL.md").write_text("---\nname: " + name + "\n---\n", encoding="utf-8")
    (tmp_path / "alpha" / "scripts").mkdir()
    (tmp_path / "alpha" / "scripts" / "run.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / "plain").mkdir()
    (tmp_path / "plain" / "notes.md").write_text("# no Skill here\n", encoding="utf-8")
    skill = next(hook for hook in _yaml(HOOKS_PATH) if hook["id"] == "probebox-scan-skill")
    argv = shlex.split(skill["entry"])
    argv[0] = str(python)

    # An asset beside a SKILL.md counts as a change to that Skill, and two files of one Skill are one scan.
    completed = subprocess.run(
        [*argv, str(tmp_path / "alpha" / "scripts" / "run.py"), str(tmp_path / "alpha" / "SKILL.md"),
         str(tmp_path / "beta" / "SKILL.md"), str(tmp_path / "plain" / "notes.md")],
        env=env, cwd=tmp_path, check=False,
    )
    assert completed.returncode == 0
    assert _logged(log) == [
        "scan-skill", str((tmp_path / "alpha").resolve()), "--fail-on", "high",
        "scan-skill", str((tmp_path / "beta").resolve()), "--fail-on", "high",
    ]

    failing = subprocess.run(
        [*argv, str(tmp_path / "alpha" / "SKILL.md")],
        env={**env, "STUB_EXIT": "1"}, cwd=tmp_path, check=False,
    )
    assert failing.returncode == 1


def test_scan_skill_hook_stops_at_the_working_tree_root(tmp_path: Path) -> None:
    """A `SKILL.md` above the working tree is not a Skill of this commit, so the walk stops at `cwd`.

    The hook runs from the repository root; a checkout nested inside a directory that holds a
    `SKILL.md` must not have its ordinary files audited (and blocked) as that outer Skill.
    """
    python, stub_env, log = _stub_install(tmp_path)
    env = {**os.environ, **stub_env}
    repo = tmp_path / "outer" / "repo"
    (repo / "pkg").mkdir(parents=True)
    (tmp_path / "outer" / "SKILL.md").write_text("---\nname: outer\n---\n", encoding="utf-8")
    (repo / "pkg" / "notes.md").write_text("# no Skill here\n", encoding="utf-8")
    (repo / "skill").mkdir()
    (repo / "skill" / "SKILL.md").write_text("---\nname: inner\n---\n", encoding="utf-8")
    argv = shlex.split(next(hook for hook in _yaml(HOOKS_PATH) if hook["id"] == "probebox-scan-skill")["entry"])
    argv[0] = str(python)

    # The outer directory has a SKILL.md, but the changed file's own tree has none: nothing is scanned.
    completed = subprocess.run(
        [*argv, str(repo / "pkg" / "notes.md")], env=env, cwd=repo, check=False,
    )
    assert completed.returncode == 0
    assert _logged(log) == []

    # A Skill inside the working tree is still found, and it is the only directory scanned.
    assert (repo / "skill" / "SKILL.md").is_file()
    found = subprocess.run(
        [*argv, str(repo / "skill" / "SKILL.md"), str(repo / "pkg" / "notes.md")],
        env=env, cwd=repo, check=False,
    )
    assert found.returncode == 0
    assert _logged(log) == ["scan-skill", str((repo / "skill").resolve()), "--fail-on", "high"]
