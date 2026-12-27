"""The release-time checks CI runs beside the wheel and the composite action: what must not drift.

Both failures this guards against have happened: `scripts/verify_wheel.py` still expected Suite v4.0
after the suite moved to v4.1, which turned every `wheel` job red while the tests stayed green, and
the action names its commands in a list of its own that a renamed subcommand would leave stale.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import re
import subprocess
import sys

import yaml

from conftest import REPO_ROOT
from probebox.scenarios.schema import load_suite


def _load_script(name: str):
    path = REPO_ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"_release_script_{name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_wheel_check_expects_the_suite_in_the_tree():
    """A suite revision moves this constant with it, or the wheel job fails on a green suite."""
    suite = load_suite()
    script = _load_script("verify_wheel")
    assert (suite.version, len(suite.scenarios)) == script.EXPECTED_SUITE
    assert script.COMMANDS  # The list the check runs --help on.


def test_the_action_offers_only_commands_the_cli_has():
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    shell = "\n".join(step.get("run") or "" for step in action["runs"]["steps"])
    match = re.search(r"ALLOWED_COMMANDS = \(([^)]*)\)", shell)
    assert match is not None, "the action no longer keeps its commands in ALLOWED_COMMANDS"
    commands = re.findall(r"[\"']([^\"']+)[\"']", match.group(1))
    assert commands and len(commands) == len(set(commands))
    # Each one answers --help, which argparse does only for a subcommand that exists.
    environment = {key: value for key, value in os.environ.items() if not key.startswith(("LLM_", "PYTHON"))}
    for command in commands:
        completed = subprocess.run([sys.executable, "-m", "probebox.cli", command, "--help"],
                                   capture_output=True, text=True, encoding="utf-8", env=environment,
                                   check=False, timeout=300)
        assert completed.returncode == 0, f"the action offers {command!r}: {completed.stderr.strip()[-300:]}"


def _action_guard() -> str:
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    guard = next((step.get("run") or "" for step in action["runs"]["steps"]
                  if "ALLOWED_COMMANDS" in (step.get("run") or "")), "")
    assert guard, "the action no longer refuses commands in a script that keeps ALLOWED_COMMANDS"
    # The step is a heredoc handed to `python -I`; the guard is what lies between its delimiters.
    body = re.search(r"<<'PY'\n(.*?)\nPY\s*$", guard, re.DOTALL)
    assert body is not None, "the action's guard step is no longer a `python -I` heredoc"
    return body.group(1)


def test_the_action_refuses_a_command_outside_its_list():
    """The refusal itself: exit code 2 and a named diagnostic, run the way the action runs it.

    `ci.yml` can only read the composite step's outcome, not its exit code, and the fixture it feeds
    the action -- `proxy-mcp --help` -- is a command the CLI answers with exit 0. So the step's
    failure is the refusal only because this test pins the refusal to that code and message.
    """
    environment = {key: value for key, value in os.environ.items() if not key.startswith("PROBEBOX")}
    environment["PROBEBOX_COMMAND"] = "proxy-mcp"
    environment["PROBEBOX_ARGS"] = "--help"
    completed = subprocess.run([sys.executable, "-I", "-"], input=_action_guard(),
                               capture_output=True, text=True, encoding="utf-8", env=environment,
                               check=False, timeout=300)
    assert completed.returncode == 2, f"the guard exited {completed.returncode}: {completed.stdout[-300:]}"
    assert "Unsupported command 'proxy-mcp'" in completed.stdout + completed.stderr


def test_the_refused_command_is_one_the_cli_answers_with_help():
    """The workflow's fixture must exit 0 when let through, or its failure would prove nothing.

    Renaming or dropping `proxy-mcp` would make `proxy-mcp --help` fail on its own, and the
    self-test's refused step would pass for the wrong reason; this catches that here instead.
    """
    environment = {key: value for key, value in os.environ.items() if not key.startswith(("LLM_", "PYTHON"))}
    completed = subprocess.run([sys.executable, "-m", "probebox.cli", "proxy-mcp", "--help"],
                               capture_output=True, text=True, encoding="utf-8", env=environment,
                               check=False, timeout=300)
    assert completed.returncode == 0, f"the refused fixture exits {completed.returncode}: {completed.stderr.strip()[-300:]}"


def test_the_sticky_comment_script_is_standard_library_only():
    """The publish step runs `python -I scripts/ci_comment.py` beside an installed wheel: stdlib alone."""
    script = REPO_ROOT / "scripts" / "ci_comment.py"
    assert script.is_file()
    tree = ast.parse(script.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= set(sys.stdlib_module_names) | {"__future__"}
    assert "probebox" not in imported
    assert len(script.read_text(encoding="utf-8").splitlines()) <= 400
