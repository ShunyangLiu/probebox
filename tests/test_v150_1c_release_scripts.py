"""The release-time checks CI runs beside the wheel and the composite action: what must not drift.

Both failures this guards against have happened: `scripts/verify_wheel.py` still expected Suite v4.0
after the suite moved to v4.1, which turned every `wheel` job red while the tests stayed green, and
the action names its commands in a list of its own that a renamed subcommand would leave stale.
"""

from __future__ import annotations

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
