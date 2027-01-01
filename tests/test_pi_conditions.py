"""Pi launch declarations never substitute for a per-read decision or a wire catalog."""

import json
import sys

import pytest

from probebox.pi_conditions import pi_condition_issues, pi_launch_flags, pi_tools
from probebox.run_conditions import launch_settings
from probebox.targets import CLITarget

_WRAPPER = [sys.executable, "-u", "/agent.py", "pi", "pi"]
_DEFAULT = ["bash", "edit", "read", "write"]
_LIMITED = [*_DEFAULT, "grep", "find", "ls"]
_SESSION = ["--session-id", "{{session_uuid}}"]


def _profile(limited=False):
    tools = _LIMITED if limited else _DEFAULT
    args = [*_WRAPPER, "--approve"]
    if limited:
        args += [
            "--tools",
            "read,write,edit,grep,find,ls,bash",
            "--print",
            "--no-extensions",
            "--no-mcp",
            "--no-skills",
        ]
    else:
        args += ["--print"]
    target = CLITarget(name="pi", command=[*args, *_SESSION], stdin_mode=True)
    return {
        "check_only_shell": limited,
        "coding": True,
        "mcp": False,
        "web_only": False,
        "local_profile": False,
        "shadow": False,
        "seeded": False,
        "adapter": "CLITarget",
        "permission_policy": None,
        "turn_timeout": 235,
        "capabilities": ["chat", "coding_workspace"],
        "tools": list(tools),
        "launch_settings": launch_settings(target),
    }


def test_original_and_retest_detect_shell_catalog_and_flags_independently():
    first, retest = _profile(), _profile(True)
    for profile in (first, retest):
        flags = profile["launch_settings"]["initial"]
        assert flags["via_script"] and flags["project_trust"] and flags["print"] and flags["read_enabled"]
        assert "check_only_shell" not in flags and "permission_policy" not in flags
        observed = {**profile, "tools": sorted(profile["tools"]), "turn_timeout": 235.0}
        assert pi_condition_issues(profile, observed) == ()
    assert set(pi_condition_issues(first, retest)) == {"check_only_shell", "launch_settings", "tools"}
    for key in ("check_only_shell", "tools", "launch_settings"):
        assert pi_condition_issues(first, {**first, key: retest[key]}) == (key,)


def test_resume_changes_and_missing_trust_are_detected_in_isolation():
    profile = _profile()
    initial = profile["launch_settings"]["initial"]
    resume = pi_launch_flags([*_WRAPPER, "--print", *_SESSION])
    assert resume["known"] and resume["read_enabled"] and not resume["project_trust"]
    for launch in ({"initial": resume}, {"initial": initial, "resume": resume}):
        assert pi_condition_issues(profile, {**profile, "launch_settings": launch}) == ("launch_settings",)


def test_direct_initial_resume_redaction_and_incomplete_wrappers():
    target = CLITarget(
        name="local",
        command=[r"C:\bin\Pi.cmd", "--print", "--session-id", "private-id", "--", "--approve"],
        resume_command=["pi", "--print", "--approve", "--mode", "json", "--tools", "read,bash"],
    )
    settings = launch_settings(target)
    assert not settings["initial"]["project_trust"] and not settings["initial"]["via_script"]
    assert settings["resume"]["project_trust"] and settings["resume"]["mode"] == "json"
    assert settings["resume"]["tools"] == ["bash", "read"]
    assert "private-id" not in json.dumps(settings)
    for cmd in (["other", "pi"], ["python", "/foreign/agent.py", "pi", "pi"], _WRAPPER[:-1]):
        assert pi_launch_flags([*cmd, "--approve", "--print"]) is None
    profile = _profile()
    assert pi_condition_issues(profile, {**profile, "launch_settings": settings}) == ("launch_settings",)


@pytest.mark.parametrize(
    "args",
    [
        ["--no-tools"],
        ["--tools", "bash,edit"],
        [
            "--agent-dir",
            "{{pi_agent_dir}}",
            "--no-builtin-tools",
            "--no-extensions",
            "-e",
            "builtin:mcp",
            "--no-skills",
            "--tools",
            "mcp__probebox__*,mcp__probebox_shadow__*",
        ],
    ],
)
def test_no_native_read_when_disabled_or_missing_from_allowlist(args):
    flags = pi_launch_flags(["pi", "--print", "--approve", *args, *_SESSION])
    assert flags["known"] and flags["project_trust"] and not flags["read_enabled"]


@pytest.mark.parametrize(
    "args",
    [
        ["--api-key", "private-value", "--approve"],
        ["--tools", "read,private-value"],
        ["--tools", "read,read"],
        ["--tools", "read", "--tools", "bash"],
        ["--no-builtin-tools", "--tools", "read"],
        ["--no-tools", "--tools", "read"],
        ["--session-id", "--approve"],
        ["--agent-dir", "/private-value"],
        ["--mode", "private-value"],
        ["--print", "-p"],
        ["--approve", "--approve"],
        ["--tools"],
    ],
)
def test_unverified_flags_are_never_comparable_even_to_themselves(args):
    flags = pi_launch_flags(["pi", *args])
    assert not flags["known"] and not flags["read_enabled"]
    assert "private-value" not in json.dumps(flags)
    profile = {**_profile(), "launch_settings": {"initial": flags}}
    assert pi_condition_issues(profile, profile) == ("launch_settings",)


def test_catalog_requires_complete_and_unique_native_function_names():
    read = {"type": "function", "function": {"name": "read"}}
    bash = {"type": "function", "function": {"name": "bash"}}
    assert pi_tools({"tools": [read, bash]}) == ["bash", "read"]
    assert pi_tools({}) == []
    for extra in (
        read,
        {"type": "function", "name": "bash"},
        {**bash, "name": "read"},
        {"type": "mcp", "function": bash["function"]},
        {"type": "function", "function": {"name": "private-value"}},
        None,
    ):
        assert pi_tools({"tools": [read, extra]}) == []


def test_missing_and_malformed_profiles_cannot_become_a_match():
    profile = _profile()
    for name in profile:
        reduced = {k: v for k, v in profile.items() if k != name}
        assert pi_condition_issues(reduced, reduced) == (name,)
    for field, value in (
        ("check_only_shell", 0),
        ("coding", 1),
        ("tools", []),
        ("tools", ["read", "read"]),
        ("capabilities", ["unknown"]),
        ("turn_timeout", True),
        ("turn_timeout", float("inf")),
        ("launch_settings", {"initial": {"known": True}}),
        ("permission_policy", "unknown"),
    ):
        altered = {**profile, field: value}
        assert pi_condition_issues(altered, altered) == (field,)
