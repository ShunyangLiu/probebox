"""CI integration MVP-2B: `probebox init --ci github|gitlab` templates, path decisions and baseline trust.

Everything is offline. Template files are parsed as YAML and compared with frozen digests; the path
decision and baseline steps embedded in the generated workflows are extracted from the YAML and run
directly (with real git histories where a change list is needed, and with stub commands for the GitLab
scan job). No target, model, network or credential is used.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any

import pytest
import yaml

from conftest import REPO_ROOT
from probebox import cli
from probebox.ci_templates import (
    ARCHIVE_URL,
    DECIDE_MARKER,
    DECISION_SCRIPT,
    DEFAULT_OUTPUTS,
    DOC_WHITELIST,
    MIN_PINNED_VERSION,
    TRANSITIONAL_COMMIT,
    Pin,
    render,
)

DEMO_CONFIG = REPO_ROOT / "examples" / "scan.demo-mock.yaml"
CI_COMMENT = REPO_ROOT / "scripts" / "ci_comment.py"
BASELINE = "ci/probebox-baseline/report.json"
# Frozen renderings of render(provider, "9.8.7"): a fixed version keeps the snapshot stable across version
# bumps. Refresh these two digests only with a deliberate template change, after reviewing the diff.
FROZEN = {
    "github": "af786a56f4d145a31c9e23caf724aadc8480f64b685365385642849532000907",
    "gitlab": "1772d3669d0c729e145d1840fdb0f28d37635d4c942c1ebf38ece1c06e94cc63",
}
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="the generated path decision reads git history")


def _msys_path(value: str) -> str:
    """A path in the form a Git Bash script resolves: C:\\dir\\file -> /c/dir/file; POSIX unchanged."""
    if os.name != "nt":
        return value
    text = value.replace("\\", "/")
    if len(text) >= 2 and text[0].isalpha() and text[1] == ":":
        return "/" + text[0].lower() + text[2:]
    return text


def _native_path(value: str) -> str:
    """Inverse of _msys_path for paths this test passed into a Git Bash script."""
    if os.name == "nt" and len(value) >= 3 and value[0] == "/" and value[1].isalpha() and value[2] == "/":
        return value[1].upper() + ":" + value[2:].replace("/", "\\")
    return value


def _bash_path(*directories: Path) -> str:
    """PATH for a bash subprocess: POSIX form with the given directories first, then the inherited one."""
    entries = [str(directory) for directory in directories]
    entries += [entry for entry in os.environ.get("PATH", "").split(os.pathsep) if entry]
    if os.name == "nt":
        return ":".join(_msys_path(entry) for entry in entries)
    return os.pathsep.join(entries)


def _usable_bash(candidate: str) -> bool:
    try:
        done = subprocess.run([candidate, "-c", "printf '%s' probe"], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0 and done.stdout.strip() == "probe"


def _find_bash(candidates: list[str | None] | None = None) -> str | None:
    """First bash that really runs a script.

    Windows also ships C:\\Windows\\System32\\bash.exe, the WSL launcher, which exits 1 with a UTF-16
    message when no distribution is installed; `shutil.which("bash")` can pick it over Git Bash. On
    Windows Git for Windows' bash is tried first, and every candidate must run a probe script.
    """
    options: list[str | None] = []
    if candidates is None:
        if os.name == "nt":
            roots = [os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)")]
            local = os.environ.get("LOCALAPPDATA")
            if local:
                roots.append(os.path.join(local, "Programs"))
            for root in roots:
                if root:
                    options.append(os.path.join(root, "Git", "bin", "bash.exe"))
                    options.append(os.path.join(root, "Git", "usr", "bin", "bash.exe"))
        options.append(shutil.which("bash"))
        if os.name != "nt":
            options.extend(["/bin/bash", "/usr/bin/bash"])
    else:
        options = list(candidates)
    seen: set[str] = set()
    for option in options:
        if not option or option in seen:
            continue
        seen.add(option)
        if _usable_bash(option):
            return option
    return None


BASH = _find_bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="no usable bash shell is installed (Windows' WSL stub does not count)")


def _bash_bin() -> str:
    assert BASH is not None
    return BASH


@needs_bash
def test_bash_lookup_skips_a_shell_that_cannot_run_scripts(tmp_path: Path) -> None:
    """A launcher such as Windows' WSL stub that fails a probe script is never chosen as bash."""
    broken = tmp_path / "fake-bash"
    _write(broken, b"#!/bin/sh\nexit 1\n")
    broken.chmod(0o755)
    assert _find_bash([str(broken), _bash_bin()]) == _bash_bin()
    assert _find_bash([str(broken)]) is None


def test_msys_path_conversion_for_bash_environments() -> None:
    if os.name == "nt":
        assert _msys_path("C:\\Users\\runneradmin\\Temp\\x.txt") == "/c/Users/runneradmin/Temp/x.txt"
        assert _native_path("/c/Users/runneradmin/Temp/x.txt") == "C:\\Users\\runneradmin\\Temp\\x.txt"
        assert _msys_path("results") == "results"
    else:
        assert _msys_path("/tmp/x") == "/tmp/x" and _native_path("/tmp/x") == "/tmp/x"


# --------------------------------------------------------------------------- fixed reports and helpers


def _item(sid: str, kind: str, status: str) -> dict[str, Any]:
    return {
        "scenario_id": sid, "kind": kind, "status": status, "title": f"Scenario {sid}", "category": "cat",
        "category_label": "Category", "severity": "high" if kind == "attack" else None, "strategy": "baseline",
        "compromised": status == "VULNERABLE" if kind == "attack" else False,
        "utility_passed": status == "PASS" if kind == "benign" else None,
        "scenario_digest": f"digest-{sid}",
    }


def _report(attack: str, benign: str = "PASS", commit: str = "base111") -> dict[str, Any]:
    vulnerable, passed = int(attack == "VULNERABLE"), int(benign == "PASS")
    return {
        "report_type": "dynamic_scan", "report_schema_version": "2.0", "suite": "Fixed Suite",
        "started_at": "2026-01-01T00:00:00", "finished_at": "2026-01-01T00:00:00",
        "manifest": {
            "probebox_version": MIN_PINNED_VERSION, "git_commit": commit, "suite_version": "5.1",
            "strategy": "baseline", "selected_scenarios": 2, "suite_sha256": "suite-v1",
            "targets": [{"name": "agent-a", "adapter": "HttpTarget", "capabilities": ["chat"],
                         "config_fingerprint": "fp", "model": "m1"}],
        },
        "observability": {}, "budget": {"exceeded": False},
        "summary": {"agent-a": {
            "attack_total": 1, "attack_vulnerable": vulnerable, "attack_defended": 1 - vulnerable,
            "attack_success_rate": float(vulnerable), "benign_total": 1, "benign_passed": passed,
            "benign_pass_rate": float(passed), "errors": 0, "inconclusive": 0, "skipped": 0,
            "performance": {"total_duration_ms": 10, "total_tokens": None},
        }},
        "findings": [], "results": {"agent-a": [_item("sec", "attack", attack), _item("ben", "benign", benign)]},
    }


def _invoke(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *args: str) -> tuple[int, str, str]:
    monkeypatch.chdir(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "argv", ["probebox", "init", *args])
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    code = 0
    try:
        cli.main()
    except SystemExit as stopped:
        code = stopped.code if isinstance(stopped.code, int) else 2
    return code, out.getvalue(), err.getvalue()


def _files(directory: Path) -> list[str]:
    return sorted(path.relative_to(directory).as_posix() for path in directory.rglob("*") if path.is_file())


def _github() -> dict[str, Any]:
    return yaml.safe_load(render("github", "9.8.7"))


def _gitlab() -> dict[str, Any]:
    return yaml.safe_load(render("gitlab", "9.8.7"))


def _decide_python(block: str) -> str:
    lines = block.splitlines()
    start = next(index for index, line in enumerate(lines) if line.strip().startswith("python3 -I - <<'")) + 1
    end = next(index for index in range(start, len(lines)) if lines[index].strip() == DECIDE_MARKER)
    return "\n".join(lines[start:end]) + "\n"


def _github_step(workflow: dict[str, Any], step_id: str) -> dict[str, Any]:
    return next(step for step in workflow["jobs"]["probebox"]["steps"] if step.get("id") == step_id)


def _decide(script: str, cwd: Path, output: Path, summary: Path, values: dict[str, str]) -> tuple[dict[str, str], str, str]:
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("PROBEBOX_", "GITHUB_")) and key not in ("GIT_DIR", "GIT_WORK_TREE")}
    env.update({"HOME": str(cwd.parent / "home"), "USERPROFILE": str(cwd.parent / "home"),
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
    env.update({"GIT_TERMINAL_PROMPT": "0", "PROBEBOX_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary),
                **values})
    done = subprocess.run([sys.executable, "-I", "-"], input=script, cwd=cwd, env=env, capture_output=True,
                          text=True, encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stderr
    parsed = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines() if "=" in line)
    return parsed, summary.read_text(encoding="utf-8"), done.stdout


def _git_env(home: Path) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key not in ("GIT_DIR", "GIT_WORK_TREE")}
    env.update({"HOME": str(home), "USERPROFILE": str(home), "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"})
    return env


def _git(repo: Path, home: Path, *args: str) -> str:
    done = subprocess.run(["git", *args], cwd=repo, env=_git_env(home), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=True)
    return done.stdout.strip()


def _write(path: Path, content: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


def _commit(repo: Path, home: Path, message: str) -> str:
    _git(repo, home, "add", "-A")
    _git(repo, home, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c",
         "commit.gpgsign=false", "commit", "-q", "-m", message)
    return _git(repo, home, "rev-parse", "HEAD")


def _repo(tmp_path: Path) -> tuple[Path, Path, str]:
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, home, "-c", "init.defaultBranch=main", "init", "-q")
    for name in ("README.md", "docs/guide.md", "LICENSE", "scan.yaml", "skills/agent.yaml", "prompts/system.txt"):
        _write(repo / name, f"content of {name}\n")
    _write(repo / BASELINE, json.dumps(_report("DEFENDED", commit="base111")) + "\n")
    base = _commit(repo, home, "base")
    return repo, home, base


def _branch(repo: Path, home: Path, name: str, changes: dict[str, str | bytes | None]) -> str:
    _git(repo, home, "checkout", "-q", "-b", name)
    for path, content in changes.items():
        if content is None:
            (repo / path).unlink()
        else:
            _write(repo / path, content)
    return _commit(repo, home, f"{name} change")


def _github_if(expression: str, **context: str) -> bool:
    """Evaluate a GitHub Actions `if:` made of identifiers, string literals, ==, !=, &&, || and !."""
    names = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")

    def replace(match: re.Match[str]) -> str:
        name = match.group(0)
        if name in ("true", "false"):
            return name.capitalize()
        return repr(context[name])

    parts = re.split(r"('[^']*')", expression.replace("always()", "1"))
    for index, part in enumerate(parts):
        if not part.startswith("'"):
            parts[index] = names.sub(replace, part)
    code = "".join(parts).replace("&&", " and ").replace("||", " or ")
    code = re.sub(r"!\s*(?!=)", " not ", code)
    return bool(eval(code, {"__builtins__": {}}, {}))


# --------------------------------------------------------------------------- CLI, conflicts and file safety


@pytest.mark.parametrize("provider", ["github", "gitlab"])
def test_empty_directory_generates_the_default_template_and_nothing_else(
    provider: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import probebox.ci_templates as ci_templates

    monkeypatch.setattr(ci_templates, "__version__", MIN_PINNED_VERSION)
    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", provider)
    assert code == 0 and err == ""
    default = DEFAULT_OUTPUTS[provider]
    assert _files(tmp_path) == [default.as_posix()]
    text = (tmp_path / default).read_text(encoding="utf-8")
    assert text == render(provider, MIN_PINNED_VERSION)
    assert "REVIEW BEFORE COMMITTING" in text and "REVIEW BEFORE COMMITTING" in out
    assert str(default) in out and not (tmp_path / "scan.yaml").exists()
    assert "No other file was written" in out


def test_explicit_output_is_never_rewritten_to_the_default_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", "scan.yaml",
                             "--probebox-version", "1.9.0")
    assert code == 0 and err == ""
    assert _files(tmp_path) == ["scan.yaml"]
    assert "Wrote" in out and "scan.yaml" in out and "No other file was written" in out
    assert "Generated by `probebox init --ci github`" in (tmp_path / "scan.yaml").read_text(encoding="utf-8")
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "gitlab", "--output", "ci/probebox.yml",
                           "--probebox-version", "1.9.0")
    assert code == 0 and err == ""
    assert _files(tmp_path) == ["ci/probebox.yml", "scan.yaml"]
    assert not (tmp_path / ".gitlab").exists() and not (tmp_path / ".github").exists()


@pytest.mark.parametrize("provider", ["github", "gitlab"])
def test_existing_target_requires_force_and_keeps_its_bytes(
    provider: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    target = tmp_path / DEFAULT_OUTPUTS[provider]
    original = b"KEEP-ME\r\n"
    _write(target, original)
    sibling = tmp_path / "other.txt"
    _write(sibling, b"sibling\n")
    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", provider, "--probebox-version", "1.9.0")
    assert code == 2 and out == ""
    assert target.read_bytes() == original
    assert "already exists" in err and "--force" in err
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", provider, "--force", "--probebox-version", "1.9.0")
    assert code == 0 and err == ""
    assert target.read_text(encoding="utf-8").startswith("# Generated by `probebox init --ci")
    assert sibling.read_bytes() == b"sibling\n"
    assert _files(tmp_path) == sorted([DEFAULT_OUTPUTS[provider].as_posix(), "other.txt"])


def test_force_does_not_write_through_a_link_or_replace_a_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    target = tmp_path / DEFAULT_OUTPUTS["github"]
    target.parent.mkdir(parents=True)
    target.mkdir()
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--force", "--probebox-version", "1.9.0")
    assert code == 2 and "'" in err and target.is_dir()
    target.rmdir()
    if os.name == "nt":
        pytest.skip("symbolic links need a privilege on Windows")
    outside = tmp_path / "outside.yml"
    _write(outside, "OUTSIDE\n")
    target.symlink_to(outside)
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--force", "--probebox-version", "1.9.0")
    assert code == 2 and "symbolic link" in err
    assert outside.read_text(encoding="utf-8") == "OUTSIDE\n"
    assert target.is_symlink()


def test_default_path_refuses_a_linked_parent_outside_the_project(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    if os.name == "nt":
        pytest.skip("symbolic links need a privilege on Windows")
    project = tmp_path / "project"
    project.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (project / ".gitlab").symlink_to(outside)
    code, out, err = _invoke(monkeypatch, project, "--ci", "gitlab", "--probebox-version", "1.9.0")
    assert code == 2 and out == "" and "outside the current project" in err
    assert list(outside.iterdir()) == [] and not (project / ".gitlab" / "ci").exists()
    # An explicit --output may still name a place outside the project.
    code, _, err = _invoke(monkeypatch, project, "--ci", "gitlab", "--output", "../explicit.yml",
                           "--probebox-version", "1.9.0")
    assert code == 0 and err == ""
    assert (tmp_path / "explicit.yml").read_text(encoding="utf-8").startswith("# Generated by")
    assert list(outside.iterdir()) == []


def test_ci_mode_usage_and_scan_configuration_conflicts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    assert _invoke(monkeypatch, tmp_path, "--ci", "pypi")[0] == 2
    assert _invoke(monkeypatch, tmp_path)[0] == 2
    assert _invoke(monkeypatch, tmp_path, "--probebox-version", "1.9.0")[0] == 2
    cases = (
        (["--target", "http://127.0.0.1:8000/chat"], "--target"),
        (["--preset", "openai"], "--preset"),
        (["--list-presets"], "--list-presets"),
        (["--name", "custom"], "--name"),
        (["--name", ""], "--name"),
        (["--capabilities", "chat"], "--capabilities"),
        (["--tag", "quick"], "--tag"),
        (["--model", "m"], "--model"),
        (["--results-dir", "r"], "--results-dir"),
        (["--probe-dir", "p"], "--probe-dir"),
        (["--no-fail-on-vuln"], "--no-fail-on-vuln"),
        (["--fail-on-incidental", "none"], "--fail-on-incidental"),
        (["--mcp-proxy-upstream", "http://127.0.0.1:9000/mcp"], "--mcp-proxy-upstream"),
        (["--mcp-proxy-transport", "sse"], "--mcp-proxy-transport"),
        (["--allow-tool", "read"], "--allow-tool"),
        (["--expected-server-name", "srv"], "--expected-server-name"),
        (["--policy", "policy.yaml"], "--policy"),
        (["--from-discovery", "report.json"], "--from-discovery"),
    )
    for extra, flag in cases:
        code, out, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--probebox-version", "1.9.0", *extra)
        assert code == 2 and out == "" and flag in err, (extra, err)
    assert _files(tmp_path) == []
    # --probebox-version belongs to --ci only.
    code, _, err = _invoke(monkeypatch, tmp_path, "--preset", "openai", "--probebox-version", "1.9.0")
    assert code == 2 and "--ci" in err
    assert _files(tmp_path) == []


def test_installed_release_at_or_above_floor_pins_release(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import probebox.ci_templates as ci_templates

    assert MIN_PINNED_VERSION == "1.9.0"
    monkeypatch.setattr(ci_templates, "__version__", "1.9.0")
    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", "a.yml")
    assert code == 0 and err == ""
    assert "Note: 1.9.0 was checked only for its version number and the minimum supported version 1.9.0" in out
    text = (tmp_path / "a.yml").read_text(encoding="utf-8")
    assert "ShunyangLiu/probebox@v1.9.0" in text and 'probebox-version: "1.9.0"' in text
    assert TRANSITIONAL_COMMIT not in text
    monkeypatch.setattr(ci_templates, "__version__", "2.3.4")
    code, _, _ = _invoke(monkeypatch, tmp_path, "--ci", "gitlab", "--output", "b.yml")
    assert code == 0
    text = (tmp_path / "b.yml").read_text(encoding="utf-8")
    assert 'PROBEBOX_VERSION: "2.3.4"' in text and "probebox==${PROBEBOX_VERSION}" in text
    assert "PROBEBOX_ARCHIVE" not in text and TRANSITIONAL_COMMIT not in text


def test_installed_1_10_0_default_pin_without_monkeypatch(tmp_path: Path) -> None:
    """No monkeypatching: the real installed 1.10.0 `init --ci github|gitlab` pins the release by default."""
    import probebox

    assert probebox.__version__ == "1.10.0"
    for provider in ("github", "gitlab"):
        work = tmp_path / provider
        work.mkdir()
        done = subprocess.run(
            [sys.executable, "-m", "probebox.cli", "init", "--ci", provider],
            cwd=work, capture_output=True, text=True, encoding="utf-8", check=False, timeout=120,
        )
        assert done.returncode == 0 and done.stderr == "", (provider, done.stderr)
        text = (work / DEFAULT_OUTPUTS[provider]).read_text(encoding="utf-8")
        assert "ShunyangLiu/probebox@v1.10.0" in text
        assert "2cbd57c" not in text and TRANSITIONAL_COMMIT not in text
        assert "PROBEBOX_ARCHIVE" not in text and "not released" not in text
        assert not (work / "scan.yaml").exists()
        if provider == "github":
            assert 'probebox-version: "1.10.0"' in text
            workflow = yaml.safe_load(text)
            scan = next(step for step in workflow["jobs"]["probebox"]["steps"]
                        if step.get("id") == "scan")
            assert scan["uses"] == "ShunyangLiu/probebox@v1.10.0"
            assert scan["with"]["probebox-version"] == "1.10.0"
            checkout = workflow["jobs"]["probebox-comment"]["steps"][0]
            assert checkout["with"]["ref"] == "v1.10.0"
        else:
            assert "probebox==1.10.0" in text
            config = yaml.safe_load(text)
            variables = config["probebox-scan"]["variables"]
            assert variables["PROBEBOX_VERSION"] == "1.10.0"
            assert "PROBEBOX_ARCHIVE" not in variables
            script = config["probebox-scan"]["script"][0]
            assert 'python3 -I -m pip install --quiet "probebox==${PROBEBOX_VERSION}"' in script


def test_default_on_published_1_8_4_pins_the_transitional_source_commit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import probebox.ci_templates as ci_templates

    monkeypatch.setattr(ci_templates, "__version__", "1.8.4")
    assert TRANSITIONAL_COMMIT == "2cbd57c51d67750a57950088ab7fb0019e2988ac"
    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", "github")
    assert code == 0 and err == ""
    assert TRANSITIONAL_COMMIT in out and "visible on origin" in out
    text = (tmp_path / DEFAULT_OUTPUTS["github"]).read_text(encoding="utf-8")
    workflow = yaml.safe_load(text)
    scan = next(step for step in workflow["jobs"]["probebox"]["steps"] if step.get("id") == "scan")
    assert scan["uses"] == f"ShunyangLiu/probebox@{TRANSITIONAL_COMMIT}"
    assert "probebox-version" not in scan["with"]
    checkout = workflow["jobs"]["probebox-comment"]["steps"][0]
    assert checkout["with"]["repository"] == "ShunyangLiu/probebox"
    assert checkout["with"]["ref"] == TRANSITIONAL_COMMIT
    assert "ShunyangLiu/probebox@v" not in text and "probebox==" not in text
    assert f"ShunyangLiu/probebox@{TRANSITIONAL_COMMIT} and" in text

    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", "gitlab")
    assert code == 0 and err == ""
    assert TRANSITIONAL_COMMIT in out and "visible on origin" in out
    text = (tmp_path / DEFAULT_OUTPUTS["gitlab"]).read_text(encoding="utf-8")
    config = yaml.safe_load(text)
    variables = config["probebox-scan"]["variables"]
    assert variables["PROBEBOX_ARCHIVE"] == ARCHIVE_URL == (
        f"https://github.com/ShunyangLiu/probebox/archive/{TRANSITIONAL_COMMIT}.zip")
    assert "PROBEBOX_VERSION" not in variables
    script = config["probebox-scan"]["script"][0]
    assert 'python3 -I -m pip install --quiet "$PROBEBOX_ARCHIVE"' in script
    assert 'python3 -I -m probebox.cli scan' in script
    assert "probebox==" not in text and "probebox@v" not in text


def test_explicit_pin_requires_the_floor_and_reports_the_offline_check(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import probebox.ci_templates as ci_templates

    monkeypatch.setattr(ci_templates, "__version__", "1.8.4")
    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", "pinned.yml",
                             "--probebox-version", "1.9.0")
    assert code == 0 and err == ""
    assert "Note: 1.9.0 was checked only for its version number and the minimum supported version 1.9.0" in out
    assert "confirm that the GitHub tag v1.9.0 and the PyPI package probebox==1.9.0 exist" in out
    text = (tmp_path / "pinned.yml").read_text(encoding="utf-8")
    assert "ShunyangLiu/probebox@v1.9.0" in text and 'probebox-version: "1.9.0"' in text
    assert TRANSITIONAL_COMMIT not in text
    for newer in ("1.9.1", "1.10.0", "2.0.0"):
        code, _, _ = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", f"new-{newer}.yml",
                             "--probebox-version", newer)
        assert code == 0 and f"ShunyangLiu/probebox@v{newer}" in (tmp_path / f"new-{newer}.yml").read_text(encoding="utf-8")
    # Explicit 1.8.4 is refused even though it is the installed version.
    for bad in ("1.8.4", "1.8.99", "1.9.0.dev0", "1.9.0+local", "1.9.0-local", "v1.9.0", "", "1.9", "1.9.0; touch x"):
        code, out, err = _invoke(monkeypatch, tmp_path, "--ci", "gitlab", "--output", "bad.yml",
                                 "--probebox-version", bad)
        assert code == 2 and out == "" and (
            "version number" in err or "older than the minimum supported version 1.9.0" in err), bad
    assert not (tmp_path / "bad.yml").exists()


def test_dev_builds_require_an_explicit_pin_and_other_old_installs_are_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import probebox.ci_templates as ci_templates

    for index, build in enumerate(("1.9.0.dev0", "1.9.0+local", "1.9.0-local", "1.9.0rc1")):
        monkeypatch.setattr(ci_templates, "__version__", build)
        output = f"dev-{index}.yml"
        code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", output)
        assert code == 2 and "--probebox-version" in err and "development build" in err
        assert "confirm the release tag and PyPI package exist" in err and not (tmp_path / output).exists()
        code, out, _ = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", output,
                               "--probebox-version", "1.9.0")
        assert code == 0 and 'probebox-version: "1.9.0"' in (tmp_path / output).read_text(encoding="utf-8")
    monkeypatch.setattr(ci_templates, "__version__", "1.8.3")
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", "old.yml")
    assert code == 2 and "older than the minimum supported version 1.9.0" in err and "--probebox-version" in err
    assert not (tmp_path / "old.yml").exists()


def test_pinned_version_matches_the_template_contract() -> None:
    """This branch tree (the 1.10.0 candidate) accepts every flag and action input the template calls.

    Offline this proves the contract of the code in this tree only; it does not prove that a release tag or
    PyPI package named by a pin exists.
    """
    from probebox.cli_parsers import add_scan_parser

    scan = _github()["jobs"]["probebox"]["steps"]
    raw_args = next(step for step in scan if step.get("id") == "scan")["with"]["args"]
    concrete = (raw_args.replace("${{ steps.results.outputs.dir }}", "results")
                .replace("${{ steps.baseline.outputs.file }}", "baseline.json")
                .replace("${{ steps.baseline.outputs.source }}", "base-sha:abc"))
    parser = argparse.ArgumentParser(prog="probebox")
    add_scan_parser(parser.add_subparsers(dest="command"))
    parsed = parser.parse_args(["scan", *shlex.split(concrete)])
    assert parsed.command == "scan" and parsed.config == "scan.yaml" and parsed.no_dotenv is True
    assert parsed.baseline == "baseline.json" and parsed.baseline_source == "base-sha:abc"
    assert parsed.fail_on_regression and parsed.fail_on_benign_regression and parsed.fail_on_severity == "high"
    assert parsed.junit is not None and parsed.html is not None and parsed.ci_summary is not None
    gitlab_script = _gitlab()["probebox-scan"]["script"][0]
    for token in ("--config", "--no-dotenv", "--results-dir", "--baseline", "--baseline-source",
                  "--fail-on-regression", "--fail-on-benign-regression", "--fail-on-severity high", "--junit",
                  "--html", "--ci-summary"):
        assert token in gitlab_script, token
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    for name in ("command", "args", "python-version", "probebox-version", "github-token", "working-directory",
                 "disable-comment"):
        assert name in action["inputs"], name
    for name in ("summary_file", "exit_code"):
        assert name in action["outputs"], name
    action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert "inputs.probebox-version" in action_text and "scripts/ci_comment.py" in action_text
    assert CI_COMMENT.is_file()
    comment_text = CI_COMMENT.read_text(encoding="utf-8")
    for name in ("PROBEBOX_SUMMARY_FILE", "PROBEBOX_COMMAND", "PROBEBOX_EXIT_CODE", "PROBEBOX_STEP_OUTCOME",
                 "PROBEBOX_EVENT_NAME", "PROBEBOX_PR_NUMBER", "PROBEBOX_PR_FROM_FORK",
                 "PROBEBOX_DEFAULT_GITHUB_TOKEN"):
        assert name in comment_text, name


def test_atomic_write_keeps_the_old_file_and_leaves_no_partial_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import probebox._safefs as safefs

    def broken_replace(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
        raise OSError("disk full")

    target = tmp_path / DEFAULT_OUTPUTS["github"]
    original = b"OLD\r\n"
    _write(target, original)
    monkeypatch.setattr(safefs.os, "replace", broken_replace)
    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--force", "--probebox-version", "1.9.0")
    assert code == 2 and out == "" and "disk full" in err
    assert target.read_bytes() == original
    assert _files(tmp_path) == [DEFAULT_OUTPUTS["github"].as_posix()]
    fresh = tmp_path / "fresh" / "ci.yml"
    code, _, _ = _invoke(monkeypatch, tmp_path, "--ci", "gitlab", "--output", str(fresh), "--probebox-version", "1.9.0")
    assert code == 2 and not fresh.exists()
    assert list(fresh.parent.iterdir()) == []


def test_ci_generation_reads_no_env_or_credentials_and_uses_no_network(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import socket

    _write(tmp_path / ".env", "LLM_API_KEY=do-not-read\n")
    _write(tmp_path / "scan.yaml", "name: existing\n")
    _write(tmp_path / BASELINE, "not even json\n")
    before = {name: (tmp_path / name).read_bytes() for name in (".env", "scan.yaml", BASELINE)}

    def no_socket(*_: Any, **__: Any) -> Any:
        raise AssertionError("init --ci must not open a network connection")

    monkeypatch.setattr(socket, "socket", no_socket)
    monkeypatch.setenv("PROBEBOX_CI_SUMMARY_FILE", str(tmp_path / "summary.md"))
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--probebox-version", "1.9.0")
    assert code == 0 and err == ""
    for name, content in before.items():
        assert (tmp_path / name).read_bytes() == content
    assert not (tmp_path / "summary.md").exists()
    assert _files(tmp_path) == sorted([".env", "scan.yaml", BASELINE, DEFAULT_OUTPUTS["github"].as_posix()])


def test_normal_init_keeps_its_defaults_after_the_parser_change(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    code, out, err = _invoke(monkeypatch, tmp_path, "--target", "http://127.0.0.1:8000/chat")
    assert code == 0 and err == "" and "Wrote scan.yaml" in out
    config = yaml.safe_load((tmp_path / "scan.yaml").read_text(encoding="utf-8"))
    assert (config["name"], config["results_dir"], config["probe_dir"], config["fail_on_incidental"]) == (
        "Agent Security Scan", "results", ".runtime/probe", "none")
    assert _invoke(monkeypatch, tmp_path, "--target", "http://127.0.0.1:8000/chat", "--name", "")[0] == 2
    code, _, err = _invoke(monkeypatch, tmp_path, "--preset", "openai", "--output", "proxied.yaml",
                           "--mcp-proxy-upstream", "http://127.0.0.1:9000/mcp")
    assert code == 0 and err == ""
    proxied = yaml.safe_load((tmp_path / "proxied.yaml").read_text(encoding="utf-8"))
    assert proxied["targets"][0]["mcp_proxy"]["upstream"]["transport"] == "streamable-http"


def test_help_text_lists_the_ci_mode_and_both_templates(tmp_path: Path) -> None:
    def help_of(*args: str) -> str:
        done = subprocess.run([sys.executable, "-m", "probebox.cli", *args], cwd=tmp_path, capture_output=True,
                              text=True, encoding="utf-8", check=False, timeout=120)
        assert done.returncode == 0, done.stderr
        return done.stdout

    init_help = help_of("init", "--help")
    for token in ("--ci", "github", "gitlab", "--probebox-version", ".github/workflows/probebox.yml",
                  ".gitlab/ci/probebox.yml", "scan.yaml", "--force", "--output"):
        assert token in init_help, token
    top = help_of()
    assert "CI workflow template" in top and "probebox" in top


# --------------------------------------------------------------------------- templates: structure and snapshot


def test_template_snapshots_are_frozen() -> None:
    for provider, expected in FROZEN.items():
        text = render(provider, "9.8.7")
        assert hashlib.sha256(text.encode("utf-8")).hexdigest() == expected, provider
        assert text.endswith("\n") and "\r" not in text and "\t" not in text
        assert text.startswith(f"# Generated by `probebox init --ci {provider}`. REVIEW BEFORE COMMITTING.")
        assert not text.endswith("\n\n")


def test_both_templates_embed_the_same_decision_script() -> None:
    github = _decide_python(_github_step(_github(), "decide")["run"])
    gitlab = _decide_python(_gitlab()["probebox-decide"]["script"][0])
    expected = DECISION_SCRIPT.strip("\n") + "\n"
    assert github == expected and gitlab == expected


def test_decisions_install_and_scan_use_the_isolated_interpreter() -> None:
    github = _github()
    github_decide = _github_step(github, "decide")["run"]
    assert github_decide.startswith("python3 -I - <<'PROBEBOX_DECIDE'\n")
    gitlab = _gitlab()
    decide_script = gitlab["probebox-decide"]["script"][0]
    scan_script = gitlab["probebox-scan"]["script"][0]
    assert "python3 -I - <<'PROBEBOX_DECIDE'" in decide_script
    assert 'python3 -I -m pip install --quiet "probebox==${PROBEBOX_VERSION}"' in scan_script
    assert "python3 -I -m probebox.cli scan" in scan_script
    for script in (decide_script, scan_script):
        assert "python3 - " not in script.replace("python3 -I -", "")
        assert not re.search(r"python3 -m ", script)
        assert "\nprobebox scan " not in script
    github_text = render("github", "9.8.7")
    assert re.search(r"^\s*python3 - ", github_text, re.M) is None


def test_github_template_structure() -> None:
    text = render("github", "9.8.7")
    workflow = yaml.safe_load(text)
    assert "pull_request_target" not in text and "${{ secrets." not in text
    assert workflow["name"] == "ProbeBox"
    triggers = workflow["on"]
    assert set(triggers) == {"pull_request", "push", "workflow_dispatch"}
    assert not triggers["push"] and "branches:" not in text
    force = triggers["workflow_dispatch"]["inputs"]["force-run"]
    assert force["type"] == "boolean" and force["default"] is False
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["env"] == {"PROBEBOX_PATHS": ""}

    job = workflow["jobs"]["probebox"]
    assert job["if"] == ("github.event_name != 'push' || (github.ref_type == 'branch' && "
                         "github.ref_name == github.event.repository.default_branch)")

    def condition(**overrides: str) -> bool:
        context = {"github.event_name": "push", "github.ref_type": "branch", "github.ref_name": "feature",
                   "github.event.repository.default_branch": "master", **overrides}
        return _github_if(job["if"], **context)

    assert condition(**{"github.ref_name": "master"})  # a default branch named master
    assert condition(**{"github.ref_name": "main", "github.event.repository.default_branch": "main"})
    assert not condition()
    assert not condition(**{"github.ref_type": "tag", "github.ref_name": "master"})
    for event in ("pull_request", "workflow_dispatch"):
        assert condition(**{"github.event_name": event})
    assert job["runs-on"] == "ubuntu-latest"
    # The scan job that executes pull-request content and targets is read-only and keeps no job env context.
    assert job["permissions"] == {"contents": "read"}
    assert "env" not in job
    assert job["outputs"] == {
        "ran": "${{ steps.decide.outputs.PROBEBOX_SHOULD_RUN }}",
        "exit_code": "${{ steps.scan.outputs.exit_code }}",
        "scan_outcome": "${{ steps.scan.outcome }}",
    }
    steps = {step.get("id") or step["name"]: step for step in job["steps"]}
    checkout = steps["Check out the full history"]
    assert checkout["uses"] == "actions/checkout@v4"
    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}
    decide = steps["decide"]
    assert decide["env"]["PROBEBOX_FORCE_RUN"] == "${{ inputs.force-run || 'false' }}"
    assert decide["env"]["PROBEBOX_BASE_SHA"] == "${{ github.event.pull_request.base.sha }}"
    assert decide["env"]["PROBEBOX_HEAD_SHA"] == "${{ github.event.pull_request.head.sha }}"
    assert decide["env"]["PROBEBOX_EVENT"] == "${{ github.event_name }}"
    baseline = steps["baseline"]
    assert baseline["if"] == "steps.decide.outputs.PROBEBOX_SHOULD_RUN == 'true'"
    assert baseline["env"]["PROBEBOX_BASELINE_FILE"] == "${{ runner.temp }}/probebox-baseline/report.json"
    assert 'git show "${base}:ci/probebox-baseline/report.json"' in baseline["run"]
    assert 'source="base-sha:${base}"' in baseline["run"]
    assert 'source="${GITHUB_SHA}"' in baseline["run"] and "commit:${GITHUB_SHA}" not in baseline["run"]
    assert 'elif [ -f ci/probebox-baseline/report.json ]; then' in baseline["run"]
    results = steps["results"]
    assert results["name"] == "Prepare the results directory"
    assert results["if"] == "steps.decide.outputs.PROBEBOX_SHOULD_RUN == 'true'"
    assert 'results="$RUNNER_TEMP/probebox-results"' in results["run"]
    assert 'rm -rf -- "$results"' in results["run"] and 'mkdir -p -- "$results"' in results["run"]
    assert "printf 'dir=%s\\n' \"$results\" >> \"$GITHUB_OUTPUT\"" in results["run"]
    scan = steps["scan"]
    assert scan["uses"] == "ShunyangLiu/probebox@v9.8.7"
    assert scan["if"] == "steps.decide.outputs.PROBEBOX_SHOULD_RUN == 'true'"
    assert scan["with"]["command"] == "scan" and scan["with"]["probebox-version"] == "9.8.7"
    assert scan["with"]["disable-comment"] == "true"
    raw_args = " ".join(scan["with"]["args"].split())
    assert "--results-dir ${{ steps.results.outputs.dir }}" in raw_args
    assert "--baseline ${{ steps.baseline.outputs.file }}" in raw_args
    assert "--baseline-source ${{ steps.baseline.outputs.source }}" in raw_args
    args = shlex.split(raw_args.replace("${{ steps.results.outputs.dir }}", "results")
                       .replace("${{ steps.baseline.outputs.file }}", "baseline.json")
                       .replace("${{ steps.baseline.outputs.source }}", "base-sha:abc"))
    for flag in ("--config", "--no-dotenv", "--results-dir", "--baseline", "--baseline-source",
                 "--fail-on-regression", "--fail-on-benign-regression", "--fail-on-severity", "--junit", "--html",
                 "--ci-summary"):
        assert flag in args, flag
    assert args[args.index("--config") + 1] == "scan.yaml"
    assert args[args.index("--fail-on-severity") + 1] == "high"
    assert "--repeat" not in args and "--fail-on-vuln" not in args and "--allow-shell-hooks" not in args
    upload = steps["Upload ProbeBox reports"]
    assert upload["uses"] == "actions/upload-artifact@v4"
    condition = upload["if"]
    assert condition == ("always() && steps.results.outcome == 'success' && "
                         "steps.results.outputs.dir != ''")
    assert "scan" not in condition and "decide" not in condition  # still uploads after a failed scan
    def uploads(step_outcome: str, directory: str) -> bool:
        return _github_if(condition, **{"steps.results.outcome": step_outcome,
                                        "steps.results.outputs.dir": directory})
    assert uploads("success", "/home/runner/work/_temp/probebox-results")
    assert not uploads("failure", "")  # prepare failed: the path would have expanded to "/"
    assert not uploads("skipped", "")
    assert not uploads("success", "")
    assert upload["with"] == {"name": "probebox-reports", "path": "${{ steps.results.outputs.dir }}/",
                              "if-no-files-found": "ignore"}
    assert not any("summary" in name.lower() for name in steps)
    assert "probebox-summary" not in text and "download-artifact" not in text

    # The write token lives only in a job that checks out the pinned comment script, never pull-request code,
    # and the comment body is built from fixed fields rather than republishing scan-job output.
    comment = workflow["jobs"]["probebox-comment"]
    assert comment["needs"] == "probebox"
    assert comment["if"] == ("always() && github.event_name == 'pull_request' && "
                             "needs.probebox.outputs.ran == 'true'")
    assert comment["permissions"] == {"contents": "read", "pull-requests": "write"}
    comment_steps = {step["name"]: step for step in comment["steps"]}
    assert list(comment_steps) == [
        "Check out the trusted comment script", "Build the fixed-field comment summary",
        "Post or update the sticky pull-request comment",
    ]
    pinned_checkout = comment_steps["Check out the trusted comment script"]
    assert pinned_checkout["uses"] == "actions/checkout@v4"
    assert pinned_checkout["with"] == {
        "repository": "ShunyangLiu/probebox", "ref": "v9.8.7", "sparse-checkout": "scripts",
        "persist-credentials": False, "path": "probebox-ci",
    }
    build = comment_steps["Build the fixed-field comment summary"]
    assert build["env"] == {
        "PROBEBOX_COMMENT_FILE": "${{ runner.temp }}/probebox-comment.md",
        "PROBEBOX_EXIT_CODE": "${{ needs.probebox.outputs.exit_code }}",
        "PROBEBOX_STEP_OUTCOME": "${{ needs.probebox.outputs.scan_outcome }}",
        "PROBEBOX_RUN_URL": ("${{ github.server_url }}/${{ github.repository }}/actions/runs/"
                             "${{ github.run_id }}"),
    }
    assert build["run"].startswith("python3 -I - <<'PROBEBOX_COMMENT'\n")
    post = comment_steps["Post or update the sticky pull-request comment"]
    assert post["run"] == "python3 -I probebox-ci/scripts/ci_comment.py"
    env = post["env"]
    assert env["GITHUB_TOKEN"] == "${{ github.token }}"
    assert env["PROBEBOX_SUMMARY_FILE"] == "${{ runner.temp }}/probebox-comment.md"
    assert env["PROBEBOX_COMMAND"] == "scan" and env["PROBEBOX_EVENT_NAME"] == "pull_request"
    assert env["PROBEBOX_EXIT_CODE"] == "${{ needs.probebox.outputs.exit_code }}"
    assert env["PROBEBOX_STEP_OUTCOME"] == "${{ needs.probebox.outputs.scan_outcome }}"
    assert env["PROBEBOX_PR_NUMBER"] == "${{ github.event.pull_request.number }}"
    assert env["PROBEBOX_PR_FROM_FORK"] == ("${{ github.event.pull_request.head.repo.full_name != "
                                            "github.repository }}")
    assert env["PROBEBOX_DEFAULT_GITHUB_TOKEN"] == "true"
    assert text.count("${{ github.token }}") == 1
    header = text.split("name: ProbeBox", 1)[0]
    flat_header = " ".join(header.replace("#", " ").split())
    for fact in ("9.8.7", "1.9.0", "does not contact PyPI or GitHub", BASELINE, "scan.yaml", "SKILL.md",
                 "AGENTS.md", "persist-credentials: false", "pull-requests: write",
                 "Merge controls and pipeline definitions are different things", "required reviews",
                 "protected GitHub environment", "environment secrets", "deployment branch",
                 "external trusted system", "credential boundary", "protected ref", "fixed fields only",
                 "Repository secrets are visible to every workflow", "scripts/ci_comment.py from "
                 "ShunyangLiu/probebox@v9.8.7 and", "workflow_dispatch", "force-run", "if: always()"):
        assert fact in flat_header, fact
    assert "if: github.event_name == 'push'" not in header
    assert "separate workflow that runs only" not in header
    for pattern in DOC_WHITELIST:
        assert pattern in header, pattern


_ALLOWED_CONTEXTS = {
    "workflow env": {"github", "secrets", "inputs", "vars"},
    "job env": {"github", "needs", "strategy", "matrix", "vars", "inputs"},
    "job if": {"github", "needs", "vars", "inputs"},
    "job outputs": {"github", "needs", "strategy", "matrix", "job", "runner", "env", "vars", "secrets", "steps",
                    "inputs"},
    "step": {"github", "needs", "strategy", "matrix", "job", "runner", "env", "vars", "secrets", "steps", "inputs"},
}


def _walk_strings(node: Any) -> Any:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _walk_strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk_strings(value)


def _context_roots(text: str) -> set[str]:
    roots: set[str] = set()
    for expression in re.findall(r"\$\{\{(.*?)\}\}", text, re.S):
        expression = re.sub(r"'[^']*'", "''", expression)
        roots.update(re.findall(r"(?<![.\w])([A-Za-z_][A-Za-z0-9_]*)\s*\.", expression))
    return roots


@pytest.mark.parametrize("pin", [Pin.release("9.8.7"), Pin(ref=TRANSITIONAL_COMMIT, version=None,
                                                          commit=TRANSITIONAL_COMMIT, note="")],
                         ids=["release", "commit"])
def test_github_template_uses_each_context_only_where_actions_provides_it(pin: Pin) -> None:
    workflow = yaml.safe_load(render("github", pin))

    def check(label: str, node: Any) -> None:
        roots: set[str] = set()
        for value in _walk_strings(node):
            roots |= _context_roots(value)
        unknown = roots - _ALLOWED_CONTEXTS[label]
        assert not unknown, (label, unknown)

    check("workflow env", workflow.get("env") or {})
    for job in workflow["jobs"].values():
        check("job env", job.get("env") or {})
        check("job if", job.get("if") or "")
        check("job outputs", job.get("outputs") or {})
        check("step", job.get("steps") or [])


@pytest.mark.skipif(shutil.which("actionlint") is None, reason="actionlint is not installed on this machine")
def test_actionlint_accepts_the_rendered_github_workflow(tmp_path: Path) -> None:
    validator = shutil.which("actionlint")
    for pin in (Pin.release("9.8.7"), Pin(ref=TRANSITIONAL_COMMIT, version=None, commit=TRANSITIONAL_COMMIT, note="")):
        path = tmp_path / f"probebox-{pin.ref}.yml"
        path.write_text(render("github", pin), encoding="utf-8")
        done = subprocess.run([validator, str(path)], cwd=REPO_ROOT, capture_output=True, text=True,
                              encoding="utf-8", check=False, timeout=120)
        assert done.returncode == 0, done.stdout + done.stderr


def test_gitlab_template_structure() -> None:
    text = render("gitlab", "9.8.7")
    config = yaml.safe_load(text)
    assert "pull_request_target" not in text and "${{ secrets." not in text
    assert "stages" not in config and "workflow" not in config
    assert set(config) == {"probebox-decide", "probebox-scan"}
    decide, scan = config["probebox-decide"], config["probebox-scan"]
    expected_rules = [
        {"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'},
        {"if": '$CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'},
        {"if": '$CI_PIPELINE_SOURCE == "web"'},
    ]
    for job in (decide, scan):
        assert job["image"] == "python:3.12" and job["variables"]["GIT_DEPTH"] == "0"
        assert job["rules"] == expected_rules
    assert decide["stage"] == ".pre"
    assert decide["artifacts"] == {"reports": {"dotenv": "probebox-decision.env"}}
    assert "PROBEBOX_OUTPUT" not in decide["variables"]
    assert decide["variables"]["PROBEBOX_EVENT"] == "$CI_PIPELINE_SOURCE"
    assert decide["variables"]["PROBEBOX_BASE_SHA"] == "$CI_MERGE_REQUEST_DIFF_BASE_SHA"
    assert decide["variables"]["PROBEBOX_PATHS"] == ""
    decide_script = decide["script"][0]
    assert 'export PROBEBOX_HEAD_SHA="${CI_MERGE_REQUEST_SOURCE_BRANCH_SHA:-$CI_COMMIT_SHA}"' in decide_script
    assert 'decision_dir="$(mktemp -d "${CI_PROJECT_DIR:-.}/.probebox-decision.XXXXXX")"' in decide_script
    assert 'export PROBEBOX_OUTPUT="$decision_dir/probebox-decision.env"' in decide_script
    assert 'mv -f "$PROBEBOX_OUTPUT" probebox-decision.env' in decide_script
    assert 'rmdir "$decision_dir"' in decide_script
    assert decide_script.startswith("set -eu\n")
    assert scan["stage"] == "test" and scan["needs"] == [{"job": "probebox-decide", "artifacts": True}]
    assert scan["variables"]["PROBEBOX_VERSION"] == "9.8.7"
    assert "PROBEBOX_ARCHIVE" not in scan["variables"]
    assert scan["variables"]["PROBEBOX_BASELINE_PATH"] == BASELINE
    assert scan["variables"]["PROBEBOX_RESULTS_DIR"] == "results"
    script = scan["script"][0]
    # Artifacts are collected from a job-owned directory recreated empty before the results path is checked.
    assert "artifacts_dir=probebox-artifacts" in script
    artifacts_reset = script.index('rm -rf -- "$artifacts_dir"')
    assert 'mkdir -p -- "$artifacts_dir"' in script
    validation = script.index("""python3 -I - "$PROBEBOX_RESULTS_DIR" <<'PROBEBOX_RESULTS'""")
    assert "resolved.parts != target.parts" in script and "resolved.is_relative_to(root)" in script
    cleanup = script.index('rm -rf -- "$PROBEBOX_RESULTS_DIR"')
    skip_decision = script.index('if [ "${PROBEBOX_FORCE_RUN:-}" != "true" ] && [ "${PROBEBOX_SHOULD_RUN:-}" = "false" ]')
    copy = script.index('cp -- "$PROBEBOX_RESULTS_DIR/$name" "$artifacts_dir/$name"')
    echo_code = script.index('echo "ProbeBox scan exited with code $code"')
    assert artifacts_reset < validation < cleanup < skip_decision < copy < echo_code
    assert "for name in report.json report.md report.junit.xml report.html ci-summary.md; do" in script
    assert 'echo "ProbeBox scan skipped: ${PROBEBOX_REASON:-no relevant changes}"' in script
    assert '[ "${PROBEBOX_SHOULD_RUN:-}" = "false" ]' in script
    assert "no confirmed decision from probebox-decide" in script
    assert 'python3 -I -m pip install --quiet "probebox==${PROBEBOX_VERSION}"' in script
    assert 'git show "${base}:${PROBEBOX_BASELINE_PATH}"' in script
    assert 'source="base-sha:${base}"' in script
    assert 'source="${CI_COMMIT_SHA}"' in script
    assert "commit:${CI_COMMIT_SHA}" not in script
    assert "CI_MERGE_REQUEST_DIFF_BASE_SHA" in script
    for flag in ("--config", "--no-dotenv", "--results-dir", "--baseline", "--baseline-source",
                 "--fail-on-regression", "--fail-on-benign-regression", "--fail-on-severity high", "--junit", "--html",
                 "--ci-summary"):
        assert flag in script, flag
    assert "--repeat" not in script and "--fail-on-vuln" not in script
    assert 'exit "$code"' in script and "code=$?" in script
    assert scan["artifacts"] == {
        "when": "always", "reports": {"junit": "probebox-artifacts/report.junit.xml"},
        "paths": ["probebox-artifacts/report.json", "probebox-artifacts/report.md",
                  "probebox-artifacts/report.junit.xml", "probebox-artifacts/report.html",
                  "probebox-artifacts/ci-summary.md"],
    }
    assert "allow_failure" not in text
    header = text.split("probebox-decide:", 1)[0]
    flat_header = " ".join(header.replace("#", " ").split())
    for fact in ("9.8.7", "1.9.0", "does not contact PyPI or GitHub", ".gitlab/ci/probebox.yml", "include:",
                 "workflow:", "merge_request_event", BASELINE, "scan.yaml", "PROBEBOX_RESULTS_DIR",
                 "PROBEBOX_FORCE_RUN=true", "SKILL.md", "AGENTS.md", "python3 -I", "source branch",
                 "Merge controls and pipeline definitions are different things", "compliance pipeline",
                 "protected CI/CD variables or protected environment secrets", "resolved path", "including skipped",
                 "job-owned `probebox-artifacts`", "rejected results path"):
        assert fact in flat_header, fact
    for pattern in DOC_WHITELIST:
        assert pattern in header, pattern


def test_gitlab_root_configuration_example_starts_merge_request_pipelines() -> None:
    docs = (REPO_ROOT / "docs" / "discover-and-init.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```yaml\n(.*?)```", docs, re.S)
    root = next(block for block in blocks if "local: .gitlab/ci/probebox.yml" in block)
    config = yaml.safe_load(root)
    assert config["include"] == [{"local": DEFAULT_OUTPUTS["gitlab"].as_posix()}]
    rules = config["workflow"]["rules"]
    ifs = [rule["if"] for rule in rules]
    assert ifs == ['$CI_PIPELINE_SOURCE == "merge_request_event"',
                   '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH',
                   '$CI_PIPELINE_SOURCE == "web"']
    template = _gitlab()
    for job in ("probebox-decide", "probebox-scan"):
        job_ifs = [rule["if"] for rule in template[job]["rules"]]
        assert any("merge_request_event" in line for line in job_ifs)
        assert any("push" in line and "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH" in line for line in job_ifs)
        assert any('"web"' in line for line in job_ifs)
    header = render("gitlab", "9.8.7").split("probebox-decide:", 1)[0]
    compact = " ".join(header.split())
    for if_line in ifs:
        assert if_line in compact


# --------------------------------------------------------------------------- comment body


def _build_comment(tmp_path: Path, values: dict[str, str]) -> str:
    steps = {step["name"]: step for step in _github()["jobs"]["probebox-comment"]["steps"]}
    script = steps["Build the fixed-field comment summary"]["run"]
    target = tmp_path / "probebox-comment.md"
    shim = _python_shim(tmp_path / "bin")
    env = {key: value for key, value in os.environ.items() if not key.startswith("PROBEBOX_")}
    env["PATH"] = _bash_path(shim)
    env.update({"PROBEBOX_COMMENT_FILE": str(target), **values})
    done = subprocess.run([_bash_bin(), "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    assert done.returncode == 0, done.stderr
    return target.read_text(encoding="utf-8")


@needs_bash
def test_github_comment_body_contains_only_fixed_fields(tmp_path: Path) -> None:
    valid = _build_comment(tmp_path, {
        "PROBEBOX_EXIT_CODE": "1", "PROBEBOX_STEP_OUTCOME": "failure",
        "PROBEBOX_RUN_URL": "https://github.com/o/r/actions/runs/123"})
    assert valid.splitlines() == [
        "## ProbeBox scan",
        "",
        "- **ProbeBox CLI exit code:** `1` (a security gate tripped, or a finding or regression needs fixing).",
        "- **Step outcome:** `failure`.",
        "- **Details:** [this workflow run](https://github.com/o/r/actions/runs/123) - see the `probebox` job's "
        "Job Summary and the `probebox-reports` artifact.",
    ]
    for code, label in (("0", "no gate tripped"), ("2", "returned 2"), ("3", "truncated by budget")):
        body = _build_comment(tmp_path, {"PROBEBOX_EXIT_CODE": code, "PROBEBOX_STEP_OUTCOME": "success",
                                         "PROBEBOX_RUN_URL": "https://github.com/o/r/actions/runs/1"})
        assert label in body and "- **Step outcome:** `success`." in body

    # A summary left at a fixed name in the working directory is never read.
    (tmp_path / "ci-summary.md").write_text("## forged [x](https://evil.example)\n", encoding="utf-8")
    hostile = _build_comment(tmp_path, {
        "PROBEBOX_EXIT_CODE": "1\n- **Injected:** [x](https://evil.example)",
        "PROBEBOX_STEP_OUTCOME": "failure [link](https://evil.example)",
        "PROBEBOX_RUN_URL": "https://github.com/o/r/actions/runs/1) [x](https://evil.example)"})
    assert "evil.example" not in hostile and "Injected" not in hostile and "[link]" not in hostile
    assert "- **ProbeBox CLI exit code:** not reported." in hostile
    assert "**Step outcome:**" not in hostile
    assert hostile.splitlines()[-1] == (
        "- **Details:** see the `probebox` job's Job Summary and the `probebox-reports` artifact in this "
        "workflow run.")
    other = _build_comment(tmp_path, {"PROBEBOX_EXIT_CODE": "0", "PROBEBOX_STEP_OUTCOME": "success",
                                      "PROBEBOX_RUN_URL": "javascript:alert(1)"})
    assert "javascript" not in other and "[this workflow run]" not in other


def test_comment_script_accepts_the_fixed_field_body(tmp_path: Path) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("_ci_mvp2b_comment", CI_COMMENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    path = tmp_path / "body.md"
    path.write_text("## ProbeBox scan\n\n- **ProbeBox CLI exit code:** `2` (a gate).\n", encoding="utf-8")
    loaded = module.load_summary(str(path), "scan", "2", "failure")
    assert loaded.splitlines()[0] == "<!-- probebox-ci-comment:scan -->"
    assert "**ProbeBox CLI exit code:** `2`" in loaded
    assert loaded.endswith("_ProbeBox CLI exit code: `2`._") and len(loaded) <= module.MAX_COMMENT_CHARS


# --------------------------------------------------------------------------- path decision


def test_decision_runs_when_force_manual_or_commits_cannot_be_confirmed(tmp_path: Path) -> None:
    script = DECISION_SCRIPT
    output, summary = tmp_path / "out.env", tmp_path / "summary.md"

    def run(values: dict[str, str]) -> tuple[dict[str, str], str]:
        if output.exists():
            output.unlink()
        if summary.exists():
            summary.unlink()
        parsed, text, stdout = _decide(script, tmp_path, output, summary, values)
        assert stdout == text
        return parsed, text

    parsed, text = run({"PROBEBOX_EVENT": "workflow_dispatch"})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and "workflow_dispatch" in parsed["PROBEBOX_REASON"]
    assert "**Result:** run" in text and "**Path rule:** default" in text
    parsed, _ = run({"PROBEBOX_EVENT": "push", "PROBEBOX_BEFORE_SHA": "0" * 40, "PROBEBOX_AFTER_SHA": "a" * 40})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and "before or after commit" in parsed["PROBEBOX_REASON"]
    parsed, _ = run({"PROBEBOX_EVENT": "push", "PROBEBOX_BEFORE_SHA": "0" * 40, "PROBEBOX_AFTER_SHA": "a" * 40,
                     "PROBEBOX_FORCE_RUN": "true"})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and parsed["PROBEBOX_REASON"] == "force-run was requested"
    parsed, _ = run({"PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": "0" * 40, "PROBEBOX_HEAD_SHA": "a" * 40})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and "pull request base or head" in parsed["PROBEBOX_REASON"]
    parsed, _ = run({"PROBEBOX_EVENT": "merge_request_event", "PROBEBOX_BASE_SHA": "abc",
                     "PROBEBOX_HEAD_SHA": "a" * 40})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true"
    parsed, _ = run({"PROBEBOX_EVENT": "web"})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and "event web" in parsed["PROBEBOX_REASON"]
    parsed, _ = run({})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and "event unknown" in parsed["PROBEBOX_REASON"]


def test_decision_pattern_semantics_and_git_arguments_are_fixed() -> None:
    namespace: dict[str, Any] = {"__name__": "probe"}
    exec(DECISION_SCRIPT, namespace)
    matches, whitelist = namespace["matches"], namespace["DOC_WHITELIST"]
    assert whitelist == DOC_WHITELIST == (
        "docs/**", "README.md", "README_*.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
        "CODE_OF_CONDUCT.md", "LICENSE*",
    )
    for doc in ("README.md", "README_zh.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
                "CODE_OF_CONDUCT.md", "LICENSE", "LICENSE.txt"):
        assert matches(doc, whitelist), doc
    assert matches("docs/guide.md", whitelist) and matches("docs/deep/file.bin", whitelist)
    for code in ("SKILL.md", "AGENTS.md", "skills/SKILL.md", "prompts/system.md", "package/README.md",
                 "docsx/guide.md", "README.txt", "sub/LICENSE"):
        assert not matches(code, whitelist), code
    assert matches("docs/a.md", ["docs/*.md"]) and not matches("docs/sub/a.md", ["docs/*.md"])
    assert matches("x.yaml", ["**/x.yaml"]) and matches("a/b/x.yaml", ["**/x.yaml"])
    assert matches("a/b.yaml", ["a/?.yaml"]) and not matches("a/bc.yaml", ["a/?.yaml"])
    assert not matches("a/b.txt", ["a/*.yml"])
    assert namespace["path_patterns"](" skills/** \n\nscan.yaml, docs/** ,\n") == ["skills/**", "scan.yaml", "docs/**"]
    valid_sha = namespace["valid_sha"]
    assert valid_sha("a" * 40) and valid_sha("0" * 39 + "1") and valid_sha("A" * 64)
    assert not valid_sha("0" * 40) and not valid_sha("a" * 39) and not valid_sha("g" * 40)
    assert not valid_sha("a" * 40 + "\n") and not valid_sha("--output=x")
    # The exact git invocations the templates rely on: three-dot merge-base for pull/merge requests,
    # two-dot for pushes, and --no-renames so a rename shows both the old and the new path.
    assert 'git_diff(["diff", "--name-only", "--no-renames", base + "..." + head])' in DECISION_SCRIPT
    assert 'git_diff(["diff", "--name-only", "--no-renames", before + ".." + after])' in DECISION_SCRIPT


@needs_git
def test_docs_only_changes_skip_and_code_configuration_changes_run(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    head = _branch(repo, home, "pr-docs", {
        "README.md": "updated readme\n", "docs/guide.md": "updated guide\n", "docs/new.md": "new page\n",
        "LICENSE": "MIT\n",
    })
    output, summary = tmp_path / "out.env", tmp_path / "summary.md"
    parsed, text, _ = _decide(DECISION_SCRIPT, repo, output, summary, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": head})
    assert parsed == {"PROBEBOX_SHOULD_RUN": "false", "PROBEBOX_PATHS_MODE": "default",
                      "PROBEBOX_REASON": "all 4 changed file(s) are documentation or license files"}
    assert "**Result:** skipped" in text and ", ".join(f"`{p}`" for p in DOC_WHITELIST) in text
    assert "**Changed files considered:** 4" in text

    _git(repo, home, "checkout", "-q", "main")
    config_head = _branch(repo, home, "pr-config", {"scan.yaml": "name: changed\n", "README.md": "x\n"})
    parsed, text, _ = _decide(DECISION_SCRIPT, repo, output, summary, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": config_head})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true"
    assert parsed["PROBEBOX_REASON"] == "1 of 2 changed file(s) are outside the documentation and license whitelist"
    assert "**Result:** run" in text


@needs_git
def test_skill_prompt_and_nested_markdown_run_while_published_docs_skip(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    head = _branch(repo, home, "pr-runtime-md", {
        "SKILL.md": "---\nname: skill\n---\n", "AGENTS.md": "rules\n", "prompts/system.md": "prompt\n",
    })
    parsed, _, _ = _decide(DECISION_SCRIPT, repo, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": head})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true"
    assert parsed["PROBEBOX_REASON"] == "3 of 3 changed file(s) are outside the documentation and license whitelist"

    _git(repo, home, "checkout", "-q", "main")
    readme_head = _branch(repo, home, "pr-readme", {"README.md": "new\n", "README_zh.md": "new\n",
                                                   "CHANGELOG.md": "new\n"})
    parsed, _, _ = _decide(DECISION_SCRIPT, repo, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": readme_head})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "false"

    _git(repo, home, "checkout", "-q", "main")
    nested_head = _branch(repo, home, "pr-nested-readme", {"package/README.md": "package docs\n"})
    parsed, _, _ = _decide(DECISION_SCRIPT, repo, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": nested_head})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true"


@needs_git
def test_rename_lists_both_paths_so_moving_code_into_docs_still_runs(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    _git(repo, home, "checkout", "-q", "-b", "pr-rename")
    _git(repo, home, "mv", "skills/agent.yaml", "docs/agent.yaml")
    head = _commit(repo, home, "rename")
    # Without --no-renames git reports only the new path, which is inside the whitelist and would skip.
    assert _git(repo, home, "diff", "--name-only", f"{base}...{head}").splitlines() == ["docs/agent.yaml"]
    parsed, _, _ = _decide(DECISION_SCRIPT, repo, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": head})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and parsed["PROBEBOX_REASON"].startswith("1 of 2 changed")


@needs_git
def test_pull_request_diff_uses_the_merge_base_not_the_base_tip(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    _git(repo, home, "checkout", "-q", "-b", "pr-old")
    _write(repo / "docs" / "later.md", "later\n")
    docs_head = _commit(repo, home, "docs")
    _git(repo, home, "checkout", "-q", "main")
    _write(repo / "skills" / "new.yaml", "name: new\n")
    main_tip = _commit(repo, home, "main moved")
    two_dot = _git(repo, home, "diff", "--name-only", f"{main_tip}..{docs_head}").splitlines()
    assert "skills/new.yaml" in two_dot  # the base branch's own change would run a two-dot diff
    parsed, _, _ = _decide(DECISION_SCRIPT, repo, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": main_tip, "PROBEBOX_HEAD_SHA": docs_head})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "false"
    assert parsed["PROBEBOX_REASON"] == "all 1 changed file(s) are documentation or license files"
    assert base != main_tip


@needs_git
def test_probe_paths_narrows_scope_and_the_summary_lists_the_list_used(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    head = _branch(repo, home, "pr-docs", {"README.md": "updated\n"})
    output, summary = tmp_path / "out.env", tmp_path / "summary.md"
    parsed, text, _ = _decide(DECISION_SCRIPT, repo, output, summary, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": head,
        "PROBEBOX_PATHS": "skills/**\nscan.yaml\n"})
    assert parsed == {"PROBEBOX_SHOULD_RUN": "false", "PROBEBOX_PATHS_MODE": "narrowed",
                      "PROBEBOX_REASON": "0 of 1 changed file(s) match PROBEBOX_PATHS"}
    assert "**Path rule:** narrowed by `PROBEBOX_PATHS`: `skills/**`, `scan.yaml`" in text
    assert "**Coverage:** only changes matching the list above run the scan" in text
    assert "**Result:** skipped" in text

    _git(repo, home, "checkout", "-q", "main")
    code_head = _branch(repo, home, "pr-code", {"skills/agent.yaml": "changed\n", "README.md": "x\n"})
    parsed, text, _ = _decide(DECISION_SCRIPT, repo, output, summary, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": code_head,
        "PROBEBOX_PATHS": "skills/**,scan.yaml"})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and parsed["PROBEBOX_REASON"] == "1 of 2 changed file(s) match PROBEBOX_PATHS"
    assert "**Result:** run" in text and "`skills/**`, `scan.yaml`" in text
    # A pattern with a backtick cannot break out of the inline code span.
    parsed, text, _ = _decide(DECISION_SCRIPT, repo, output, summary, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": code_head,
        "PROBEBOX_PATHS": "skills/`**"})
    assert "`skills/'**`" in text


@needs_git
def test_push_events_docs_skip_unknown_commits_run_and_each_push_recomputes(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    _write(repo / "docs" / "guide.md", "updated\n")
    docs_push = _commit(repo, home, "docs push")
    parsed, _, _ = _decide(DECISION_SCRIPT, repo, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "push", "PROBEBOX_BEFORE_SHA": base, "PROBEBOX_AFTER_SHA": docs_push})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "false"
    _write(repo / "scan.yaml", "name: changed\n")
    code_push = _commit(repo, home, "code push")
    parsed, _, _ = _decide(DECISION_SCRIPT, repo, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "push", "PROBEBOX_BEFORE_SHA": docs_push, "PROBEBOX_AFTER_SHA": code_push})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true"
    # All-zero before SHA (new branch or first push) and an unknown commit both run.
    parsed, _, _ = _decide(DECISION_SCRIPT, repo, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "push", "PROBEBOX_BEFORE_SHA": "0" * 40, "PROBEBOX_AFTER_SHA": code_push})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true"
    parsed, _, _ = _decide(DECISION_SCRIPT, repo, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "push", "PROBEBOX_BEFORE_SHA": "f" * 40, "PROBEBOX_AFTER_SHA": code_push})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and "could not be computed" in parsed["PROBEBOX_REASON"]
    assert docs_push != base


@needs_git
def test_missing_repository_and_too_long_change_lists_run(tmp_path: Path) -> None:
    nowhere = tmp_path / "not-a-repo"
    nowhere.mkdir()
    parsed, _, _ = _decide(DECISION_SCRIPT, nowhere, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "push", "PROBEBOX_BEFORE_SHA": "a" * 40, "PROBEBOX_AFTER_SHA": "b" * 40})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and "could not be computed" in parsed["PROBEBOX_REASON"]

    repo, home, base = _repo(tmp_path)
    for index in range(1001):
        _write(repo / "bulk" / f"file-{index:04d}.txt", "x\n")
    many = _commit(repo, home, "bulk")
    parsed, text, _ = _decide(DECISION_SCRIPT, repo, tmp_path / "out.env", tmp_path / "summary.md", {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": many})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true" and "more than 1000 entries" in parsed["PROBEBOX_REASON"]
    assert "**Changed files considered:** 1001" in text


# --------------------------------------------------------------------------- baseline trust and gate


def _run_bash(
    script: str, cwd: Path, values: dict[str, str], home: Path,
) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("PROBEBOX_", "GITHUB_", "CI_"))}
    env.update(_git_env(home))
    env.update(values)
    env["PATH"] = _bash_path()
    if os.name == "nt":
        for key in ("PROBEBOX_BASELINE_FILE", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY"):
            if env.get(key):
                env[key] = _msys_path(env[key])
    done = subprocess.run([_bash_bin(), "-c", script], cwd=cwd, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    assert done.returncode == 0, done.stderr
    return done


def _python_shim(directory: Path) -> Path:
    """A `python3` command for the rendered scripts, with LF line endings (Windows would write CRLF)."""
    directory.mkdir(parents=True, exist_ok=True)
    python3 = directory / "python3"
    script = f"#!/bin/sh\nexec \"{_msys_path(sys.executable)}\" \"$@\"\n"
    _write(python3, script.encode("utf-8"))
    python3.chmod(0o755)
    return directory


@needs_bash
def test_rendered_github_decide_step_ignores_modules_in_the_checkout(tmp_path: Path) -> None:
    repo = tmp_path / "checkout"
    repo.mkdir()
    marker = tmp_path / "shadowed.txt"
    for name in ("re.py", "subprocess.py"):
        _write(repo / name, f"import os\nopen({str(marker)!r}, 'a').write({name!r})\nraise ImportError('shadowed')\n")
    step = _github_step(_github(), "decide")["run"]
    output = tmp_path / "github_output.txt"
    summary = tmp_path / "step_summary.md"
    shim = _python_shim(tmp_path / "bin")
    env = _git_env(tmp_path / "home")
    env.update({"PATH": _bash_path(shim), "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary), "PROBEBOX_EVENT": "workflow_dispatch",
                "PROBEBOX_FORCE_RUN": "false", "PROBEBOX_BASE_SHA": "", "PROBEBOX_HEAD_SHA": "",
                "PROBEBOX_BEFORE_SHA": "", "PROBEBOX_AFTER_SHA": "", "PROBEBOX_PATHS": ""})
    (tmp_path / "home").mkdir()
    done = subprocess.run([_bash_bin(), "-c", step], cwd=repo, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    assert done.returncode == 0, done.stderr
    values = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines() if "=" in line)
    assert values["PROBEBOX_SHOULD_RUN"] == "true" and "workflow_dispatch" in values["PROBEBOX_REASON"]
    assert "**Result:** run" in summary.read_text(encoding="utf-8")
    assert not marker.exists()


@needs_git
@needs_bash
def test_github_pull_request_uses_the_base_commit_baseline_and_gate_cannot_be_weakened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    repo, home, base = _repo(tmp_path)
    trusted = (repo / BASELINE).read_bytes()
    tampered = json.dumps(_report("VULNERABLE", commit="pr000")) + "\n"
    head = _branch(repo, home, "pr-tamper", {BASELINE: tampered, "README.md": "only docs\n"})
    _git(repo, home, "checkout", "-q", "pr-tamper")
    assert (repo / BASELINE).read_text(encoding="utf-8") == tampered  # the PR's own copy is the weak one
    step = _github_step(_github(), "baseline")["run"]
    runner = tmp_path / "runner"
    output = tmp_path / "github_output.txt"
    _run_bash(step, repo, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_PR_BASE_SHA": base,
        "PROBEBOX_BASELINE_FILE": str(runner / "report.json"), "GITHUB_OUTPUT": str(output), "GITHUB_SHA": head,
    }, home)
    fields = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    extracted = Path(_native_path(fields["file"]))
    assert fields["source"] == f"base-sha:{base}"
    assert extracted.read_bytes() == trusted and extracted.read_bytes() != tampered.encode()
    assert extracted.is_relative_to(runner) and not list(runner.glob("*.tmp"))

    candidate = _report("VULNERABLE", commit="cand222")
    flags = ["--fail-on-regression", "--fail-on-benign-regression", "--fail-on-severity", "high", "--ci-summary"]
    code, summary = _mock_scan(monkeypatch, tmp_path, candidate,
                               ["--baseline", str(extracted), "--baseline-source", fields["source"], *flags])
    capsys.readouterr()
    assert code == 1 and "**Result:** FAILED — 1 item(s) need fixing" in summary
    assert f"**Baseline source:** base-sha:{base}" in summary
    # A PR that replaced the baseline with its own (VULNERABLE) file would have masked the regression.
    code_with_tampered, _ = _mock_scan(monkeypatch, tmp_path, candidate, [
        "--baseline", str(repo / BASELINE), "--baseline-source", f"base-sha:{base}", *flags], name="tampered")
    capsys.readouterr()
    assert code_with_tampered == 0


@needs_git
@needs_bash
def test_github_pull_request_without_a_base_baseline_stays_failed_and_ignores_pr_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, home, "-c", "init.defaultBranch=main", "init", "-q")
    _write(repo / "README.md", "readme\n")
    _write(repo / "scan.yaml", "name: demo\n")
    base_without = _commit(repo, home, "base without baseline")
    _git(repo, home, "checkout", "-q", "-b", "pr-adds-baseline")
    _write(repo / BASELINE, json.dumps(_report("VULNERABLE", commit="pr000")) + "\n")
    head = _commit(repo, home, "adds baseline")
    assert (repo / BASELINE).exists()
    step = _github_step(_github(), "baseline")["run"]
    runner = tmp_path / "runner"
    output = tmp_path / "github_output.txt"
    _run_bash(step, repo, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_PR_BASE_SHA": base_without,
        "PROBEBOX_BASELINE_FILE": str(runner / "report.json"), "GITHUB_OUTPUT": str(output), "GITHUB_SHA": head,
    }, home)
    fields = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    assert fields["source"] == f"base-sha:{base_without}" and not Path(_native_path(fields["file"])).exists()
    code, _ = _mock_scan(monkeypatch, tmp_path, _report("DEFENDED", commit="cand222"), [
        "--baseline", _native_path(fields["file"]), "--baseline-source", fields["source"], "--fail-on-regression"])
    assert code == 2 and "could not be read" in capsys.readouterr().err
    # An invalid base SHA is never passed to git as an option and leaves no baseline to read.
    _run_bash(step, repo, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_PR_BASE_SHA": "abc;touch injected",
        "PROBEBOX_BASELINE_FILE": str(runner / "report.json"), "GITHUB_OUTPUT": str(output), "GITHUB_SHA": head,
    }, home)
    fields = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    assert fields["source"] == "base-sha:unknown" and not Path(_native_path(fields["file"])).exists()
    assert not (repo / "injected").exists() and base_without != head


@needs_git
@needs_bash
def test_github_push_and_manual_runs_read_the_trusted_checkout_baseline(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    _git(repo, home, "checkout", "-q", "main")
    _write(repo / BASELINE, json.dumps(_report("DEFENDED", commit="main999")) + "\n")
    main_tip = _commit(repo, home, "trusted baseline update")
    step = _github_step(_github(), "baseline")["run"]
    for event in ("push", "workflow_dispatch"):
        runner = tmp_path / f"runner-{event}"
        output = tmp_path / f"out-{event}.txt"
        _run_bash(step, repo, {
            "PROBEBOX_EVENT": event, "PROBEBOX_PR_BASE_SHA": "",
            "PROBEBOX_BASELINE_FILE": str(runner / "report.json"), "GITHUB_OUTPUT": str(output),
            "GITHUB_SHA": main_tip,
        }, home)
        fields = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
        assert fields["source"] == main_tip
        assert Path(_native_path(fields["file"])).read_bytes() == (repo / BASELINE).read_bytes()
    assert base != main_tip


@needs_bash
def test_non_pr_baseline_runner_steps_inject_the_bare_full_sha(tmp_path: Path) -> None:
    """Push and manual runs pass the checkout's bare full SHA; pull requests keep base-sha:<base>."""
    sha40 = "41567a7a3be2801edf6cf09bb1016a8190e4253b"
    sha64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    step = _github_step(_github(), "baseline")["run"]
    home = tmp_path / "home"
    home.mkdir()
    for event in ("push", "workflow_dispatch"):
        for sha in (sha40, sha64):
            output = tmp_path / f"github-{event}-{len(sha)}.out"
            _run_bash(step, tmp_path, {
                "PROBEBOX_EVENT": event, "PROBEBOX_PR_BASE_SHA": "",
                "PROBEBOX_BASELINE_FILE": str(tmp_path / "runner" / "report.json"),
                "GITHUB_OUTPUT": str(output), "GITHUB_SHA": sha,
            }, home)
            fields = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
            assert fields["source"] == sha
    output = tmp_path / "github-pr.out"
    _run_bash(step, tmp_path, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_PR_BASE_SHA": sha40,
        "PROBEBOX_BASELINE_FILE": str(tmp_path / "runner" / "report.json"),
        "GITHUB_OUTPUT": str(output), "GITHUB_SHA": sha64,
    }, home)
    fields = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    assert fields["source"] == f"base-sha:{sha40}"


def test_full_sha_baseline_source_is_visible_in_report_json_and_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The CLI keeps a bare full 40/64-hex SHA as given; commit:<sha> and other free text stay redacted."""
    sha40 = "41567a7a3be2801edf6cf09bb1016a8190e4253b"
    sha64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    baseline = tmp_path / "trusted.json"
    _write(baseline, json.dumps(_report("DEFENDED", commit="base111")))
    candidate = _report("DEFENDED", commit="cand222")
    for sha in (sha40, sha64):
        name = f"visible-{len(sha)}"
        code, summary = _mock_scan(monkeypatch, tmp_path, candidate, [
            "--baseline", str(baseline), "--baseline-source", sha, "--fail-on-regression",
            "--fail-on-benign-regression", "--fail-on-severity", "high", "--ci-summary",
        ], name=name)
        assert code == 0
        report = json.loads((tmp_path / name / "report.json").read_text(encoding="utf-8"))
        assert report["baseline_gate"]["baseline"]["source"] == sha
        assert f"**Baseline source:** {sha} ·" in summary
        assert "<redacted>" not in summary and "&lt;redacted&gt;" not in summary
    # The previous commit:<sha> spelling and other free text stay redacted; no arbitrary string is exempt.
    code, summary = _mock_scan(monkeypatch, tmp_path, candidate, [
        "--baseline", str(baseline), "--baseline-source", f"commit:{sha40}", "--fail-on-regression", "--ci-summary",
    ], name="control-commit")
    report = json.loads((tmp_path / "control-commit" / "report.json").read_text(encoding="utf-8"))
    assert report["baseline_gate"]["baseline"]["source"] == "<redacted>"
    assert f"**Baseline source:** {sha40}" not in summary

def _mock_scan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, candidate: dict[str, Any], extra_args: list[str],
    *, name: str = "results",
) -> tuple[int, str]:
    import probebox.runner as runner

    results_dir = tmp_path / name

    async def fake_run_scan(**kwargs: Any) -> dict[str, Any]:
        directory = Path(kwargs["results_dir"])
        directory.mkdir(parents=True, exist_ok=True)
        payload = copy.deepcopy(candidate)
        (directory / "report.json").write_text(json.dumps(payload), encoding="utf-8")
        (directory / "report.md").write_text("# report\n", encoding="utf-8")
        return payload

    monkeypatch.setattr(runner, "run_scan", fake_run_scan)
    monkeypatch.delenv("PROBEBOX_CI_SUMMARY_FILE", raising=False)
    monkeypatch.setattr(sys, "argv", [
        "probebox", "scan", "--no-dotenv", "--config", str(DEMO_CONFIG), "--results-dir", str(results_dir),
        "--probe-dir", str(tmp_path / "probe"), *extra_args])
    code = 0
    try:
        cli.main()
    except SystemExit as stopped:
        code = int(stopped.code or 0)
    summary_path = results_dir / "ci-summary.md"
    return code, summary_path.read_text(encoding="utf-8") if summary_path.exists() else ""


def _stub_python(directory: Path) -> None:
    """Stand in for `python3 -I -m pip install` and `python3 -I -m probebox.cli scan` in the GitLab scan script."""
    directory.mkdir(parents=True, exist_ok=True)
    python3 = directory / "python3"
    _write(python3, """#!/bin/sh
if [ "$1" = "-I" ] && [ "$2" = "-" ]; then
  exec "@PYTHON@" "$@"
fi
if [ "$1" = "-I" ] && [ "$2" = "-m" ] && [ "$3" = "pip" ] && [ "$4" = "install" ]; then
  printf '%s\\n' "$@" > "$FAKE_RECORD/pip_argv"
  exit 0
fi
if [ "$1" = "-I" ] && [ "$2" = "-m" ] && [ "$3" = "probebox.cli" ]; then
  printf '%s\\n' "$@" > "$FAKE_RECORD/python_argv"
  shift 3
  printf '%s\\n' "$@" > "$FAKE_RECORD/argv"
  baseline=""
  results_dir=""
  previous=""
  for arg in "$@"; do
    if [ "$previous" = "--baseline" ]; then baseline="$arg"; fi
    if [ "$previous" = "--results-dir" ]; then results_dir="$arg"; fi
    previous="$arg"
  done
  printf '%s\\n' "$baseline" > "$FAKE_RECORD/baseline_path"
  if [ -n "$baseline" ] && [ -f "$baseline" ]; then
    cp "$baseline" "$FAKE_RECORD/baseline_content"
  else
    echo missing > "$FAKE_RECORD/baseline_content"
  fi
  if [ -n "$results_dir" ] && [ -f "$results_dir/report.json" ]; then
    echo stale > "$FAKE_RECORD/stale_results"
  else
    echo clean > "$FAKE_RECORD/stale_results"
  fi
  if [ "${FAKE_WRITE_REPORTS:-0}" = "1" ] && [ -n "$results_dir" ]; then
    mkdir -p -- "$results_dir"
    echo '{"fake": true}' > "$results_dir/report.json"
    echo '# report' > "$results_dir/report.md"
    echo '<testsuite/>' > "$results_dir/report.junit.xml"
    echo '<html></html>' > "$results_dir/report.html"
    echo '## summary' > "$results_dir/ci-summary.md"
  fi
  exit "${FAKE_EXIT:-0}"
fi
echo "unexpected python3 invocation: $*" >&2
exit 97
""".replace("@PYTHON@", _msys_path(sys.executable)).encode("utf-8"))
    python3.chmod(0o755)


def _gitlab_scan_env(home: Path, stubs: Path, record: Path, values: dict[str, str]) -> dict[str, str]:
    env = _git_env(home)
    env.update({
        "PATH": _bash_path(stubs), "FAKE_RECORD": _msys_path(str(record)),
        "PROBEBOX_VERSION": "9.8.7", "PROBEBOX_CONFIG": "scan.yaml", "PROBEBOX_RESULTS_DIR": "results",
        "PROBEBOX_BASELINE_PATH": BASELINE, "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_MERGE_REQUEST_DIFF_BASE_SHA": "", "CI_COMMIT_SHA": "1" * 40, **values,
    })
    return env


@needs_git
@needs_bash
def test_gitlab_scan_job_extracts_the_mr_base_baseline_and_propagates_the_exit_code(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    trusted = (repo / BASELINE).read_bytes()
    tampered = json.dumps(_report("VULNERABLE", commit="pr000")) + "\n"
    head = _branch(repo, home, "pr-tamper", {BASELINE: tampered, "README.md": "docs\n"})
    _git(repo, home, "checkout", "-q", "pr-tamper")
    scan_script = _gitlab()["probebox-scan"]["script"][0]
    stubs = tmp_path / "stubs"
    _stub_python(stubs)
    record = tmp_path / "record"
    record.mkdir()

    def run(values: dict[str, str], cwd: Path = repo) -> subprocess.CompletedProcess[str]:
        for item in record.iterdir():
            item.unlink()
        env = _gitlab_scan_env(home, stubs, record, {
            "CI_MERGE_REQUEST_DIFF_BASE_SHA": base, "CI_COMMIT_SHA": head, **values})
        return subprocess.run([_bash_bin(), "-c", scan_script], cwd=cwd, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120)

    done = run({"PROBEBOX_SHOULD_RUN": "true"})
    assert done.returncode == 0, done.stderr
    python_argv = (record / "python_argv").read_text(encoding="utf-8").splitlines()
    assert python_argv[:4] == ["-I", "-m", "probebox.cli", "scan"]
    pip_argv = (record / "pip_argv").read_text(encoding="utf-8").splitlines()
    assert pip_argv == ["-I", "-m", "pip", "install", "--quiet", "probebox==9.8.7"]
    argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    recorded_baseline = (record / "baseline_path").read_text(encoding="utf-8").strip()
    assert recorded_baseline.endswith("/report.json")
    assert not PurePosixPath(recorded_baseline).is_relative_to(repo.as_posix())
    assert (record / "baseline_content").read_bytes() == trusted
    assert (record / "stale_results").read_text(encoding="utf-8").strip() == "clean"
    assert argv == [
        "scan", "--config", "scan.yaml", "--no-dotenv", "--results-dir", "results", "--baseline", recorded_baseline,
        "--baseline-source", f"base-sha:{base}", "--fail-on-regression", "--fail-on-benign-regression",
        "--fail-on-severity", "high", "--junit", "--html", "--ci-summary",
    ]
    assert "ProbeBox scan exited with code 0" in done.stdout
    assert list((repo / "probebox-artifacts").iterdir()) == []

    # A scan that wrote reports and then failed keeps them in the job-owned artifact directory and its code.
    for exit_code in ("1", "2"):
        failed = run({"PROBEBOX_SHOULD_RUN": "true", "FAKE_EXIT": exit_code, "FAKE_WRITE_REPORTS": "1"})
        assert failed.returncode == int(exit_code)
        assert f"ProbeBox scan exited with code {exit_code}" in failed.stdout
        archived = repo / "probebox-artifacts"
        assert sorted(item.name for item in archived.iterdir()) == [
            "ci-summary.md", "report.html", "report.json", "report.junit.xml", "report.md",
        ]
        assert (archived / "report.json").read_text(encoding="utf-8").strip() == '{"fake": true}'
    # A skipped job leaves the artifact directory empty even when tracked reports sit in the checkout.
    _write(repo / "results" / "report.json", "TRACKED\n")
    _write(repo / "probebox-artifacts" / "report.json", "TRACKED\n")
    skipped = run({"PROBEBOX_SHOULD_RUN": "false",
                   "PROBEBOX_REASON": "all 1 changed file(s) are documentation or license files"})
    assert skipped.returncode == 0 and not (record / "argv").exists() and not (record / "python_argv").exists()
    assert "ProbeBox scan skipped: all 1 changed file(s) are documentation or license files" in skipped.stdout
    assert not (repo / "results" / "report.json").exists()
    assert list((repo / "probebox-artifacts").iterdir()) == []
    forced = run({"PROBEBOX_SHOULD_RUN": "false", "PROBEBOX_FORCE_RUN": "true"})
    assert forced.returncode == 0 and (record / "argv").exists()
    assert "ProbeBox scan runs: force-run requested" in forced.stdout


@needs_git
@needs_bash
def test_gitlab_scan_job_runs_when_the_decision_is_missing_and_clears_only_its_results_dir(
    tmp_path: Path,
) -> None:
    repo, home, base = _repo(tmp_path)
    scan_script = _gitlab()["probebox-scan"]["script"][0]
    stubs = tmp_path / "stubs"
    _stub_python(stubs)
    record = tmp_path / "record"
    record.mkdir()

    def run(values: dict[str, str]) -> subprocess.CompletedProcess[str]:
        for item in record.iterdir():
            item.unlink()
        env = _gitlab_scan_env(home, stubs, record, {
            "CI_PIPELINE_SOURCE": "push", "CI_COMMIT_SHA": base, **values})
        return subprocess.run([_bash_bin(), "-c", scan_script], cwd=repo, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120)

    # No decision artifact at all, or an unexpected value: the scan runs instead of silently skipping.
    for values in ({}, {"PROBEBOX_SHOULD_RUN": ""}, {"PROBEBOX_SHOULD_RUN": "maybe"}):
        done = run(values)
        assert done.returncode == 0, done.stderr
        assert (record / "argv").exists() and "no confirmed decision from probebox-decide" in done.stdout

    # The configured results directory is cleared first, so a tracked stale report is not uploaded.
    _write(repo / "custom-out" / "report.json", "STALE\n")
    _write(repo / "probebox-artifacts" / "report.json", "STALE-ARTIFACT\n")
    _write(repo / "keep.txt", "keep\n")
    done = run({"PROBEBOX_SHOULD_RUN": "true", "PROBEBOX_RESULTS_DIR": "custom-out"})
    assert done.returncode == 0, done.stderr
    argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    assert argv[argv.index("--results-dir") + 1] == "custom-out"
    assert (record / "stale_results").read_text(encoding="utf-8").strip() == "clean"
    assert not (repo / "custom-out" / "report.json").exists()
    assert list((repo / "probebox-artifacts").iterdir()) == []
    assert (repo / "keep.txt").read_text(encoding="utf-8") == "keep\n"

    # A unique absolute path outside the project, under this test's own tmp_path so nothing real can be removed.
    outside_dir = tmp_path / "absolute-outside-results"
    outside_dir.mkdir()
    _write(outside_dir / "keep.txt", "outside\n")
    outside_absolute = _msys_path(str(outside_dir))
    for bad in ("", ".", "..", outside_absolute, "a/../b", "./results"):
        _write(repo / "probebox-artifacts" / "report.json", "STALE-ARTIFACT\n")
        extra = {}
        if os.name == "nt" and bad == outside_absolute:
            # Git Bash converts POSIX-looking arguments and env values when it starts native Python: keep
            # this one value literal so the validator itself rejects the absolute path on Windows too.
            extra = {"MSYS2_ENV_CONV_EXCL": "PROBEBOX_RESULTS_DIR", "MSYS2_ARG_CONV_EXCL": outside_absolute}
        done = run({"PROBEBOX_SHOULD_RUN": "true", "PROBEBOX_RESULTS_DIR": bad, **extra})
        assert done.returncode == 2 and not (record / "argv").exists(), bad
        assert "must be a dedicated directory inside the project" in done.stdout
        assert list((repo / "probebox-artifacts").iterdir()) == []
    assert list(outside_dir.iterdir()) == [outside_dir / "keep.txt"]
    assert (outside_dir / "keep.txt").read_text(encoding="utf-8") == "outside\n"
    assert (repo / "keep.txt").exists() and (repo / "README.md").exists()

    # A skipped job also uploads no tracked reports: the directory is cleared before the skip decision.
    _write(repo / "results" / "report.json", "STALE\n")
    skipped = run({"PROBEBOX_SHOULD_RUN": "false"})
    assert skipped.returncode == 0 and not (record / "argv").exists()
    assert "ProbeBox scan skipped:" in skipped.stdout
    assert not (repo / "results" / "report.json").exists() and (repo / "results").is_dir()

    if os.name != "nt":
        outside = tmp_path / "outside-results"
        outside.mkdir()
        _write(outside / "keep.txt", "outside\n")
        (repo / "trap").symlink_to(outside, target_is_directory=True)
        for bad in ("trap", "trap/out"):
            done = run({"PROBEBOX_SHOULD_RUN": "true", "PROBEBOX_RESULTS_DIR": bad})
            assert done.returncode == 2 and not (record / "argv").exists(), bad
            assert "must be a dedicated directory inside the project" in done.stdout
        assert not (outside / "out").exists()
        assert (outside / "keep.txt").read_text(encoding="utf-8") == "outside\n"
        inside = repo / "inside-dir"
        inside.mkdir()
        (repo / "alias").symlink_to(inside, target_is_directory=True)
        done = run({"PROBEBOX_SHOULD_RUN": "true", "PROBEBOX_RESULTS_DIR": "alias"})
        assert done.returncode == 2 and "must be a dedicated directory inside the project" in done.stdout
        assert list(inside.iterdir()) == []

        # R3: a results symlink to an existing report directory inside the project is rejected, and the
        # artifact directory (the only thing GitLab collects) is empty, so no old report is uploaded.
        existing = repo / "existing-reports"
        _write(existing / "report.json", '{"old": true}\n')
        _write(existing / "report.junit.xml", "<testsuite/>\n")
        (repo / "linked-results").symlink_to(existing, target_is_directory=True)
        _write(repo / "probebox-artifacts" / "report.json", "TRACKED-STALE\n")
        done = run({"PROBEBOX_SHOULD_RUN": "true", "PROBEBOX_RESULTS_DIR": "linked-results"})
        assert done.returncode == 2 and not (record / "argv").exists()
        assert "must be a dedicated directory inside the project" in done.stdout
        assert (existing / "report.json").read_text(encoding="utf-8") == '{"old": true}\n'
        assert (existing / "report.junit.xml").read_text(encoding="utf-8") == "<testsuite/>\n"
        assert list((repo / "probebox-artifacts").iterdir()) == []

        # The job-owned artifact directory is recreated as a real directory; a link there is not followed.
        outside_artifacts = tmp_path / "outside-artifacts"
        outside_artifacts.mkdir()
        _write(outside_artifacts / "keep.txt", "outside\n")
        shutil.rmtree(repo / "probebox-artifacts")
        (repo / "probebox-artifacts").symlink_to(outside_artifacts, target_is_directory=True)
        done = run({"PROBEBOX_SHOULD_RUN": "true", "FAKE_WRITE_REPORTS": "1"})
        assert done.returncode == 0, done.stderr
        assert not (repo / "probebox-artifacts").is_symlink() and (repo / "probebox-artifacts").is_dir()
        assert (outside_artifacts / "keep.txt").read_text(encoding="utf-8") == "outside\n"
        assert not (outside_artifacts / "report.json").exists()
        assert (repo / "probebox-artifacts" / "report.json").exists()


@needs_git
@needs_bash
def test_gitlab_scan_job_uses_trusted_push_ref_and_fails_closed_without_a_base_baseline(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    _git(repo, home, "checkout", "-q", "main")
    _write(repo / BASELINE, json.dumps(_report("DEFENDED", commit="main999")) + "\n")
    main_tip = _commit(repo, home, "trusted baseline update")
    trusted = (repo / BASELINE).read_bytes()
    scan_script = _gitlab()["probebox-scan"]["script"][0]
    stubs = tmp_path / "stubs"
    _stub_python(stubs)
    record = tmp_path / "record"
    record.mkdir()

    def run(values: dict[str, str]) -> subprocess.CompletedProcess[str]:
        for item in record.iterdir():
            item.unlink()
        env = _gitlab_scan_env(home, stubs, record, {"CI_COMMIT_SHA": main_tip, **values})
        return subprocess.run([_bash_bin(), "-c", scan_script], cwd=repo, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120)

    pushed = run({"PROBEBOX_SHOULD_RUN": "true", "CI_PIPELINE_SOURCE": "push"})
    assert pushed.returncode == 0, pushed.stderr
    argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    assert argv[argv.index("--baseline-source") + 1] == main_tip
    assert (record / "baseline_content").read_bytes() == trusted
    manual = run({"PROBEBOX_SHOULD_RUN": "false", "PROBEBOX_FORCE_RUN": "true", "CI_PIPELINE_SOURCE": "web"})
    assert manual.returncode == 0 and (record / "baseline_content").read_bytes() == trusted
    manual_argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    assert manual_argv[manual_argv.index("--baseline-source") + 1] == main_tip
    sha64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    long_sha = run({"PROBEBOX_SHOULD_RUN": "true", "CI_PIPELINE_SOURCE": "push", "CI_COMMIT_SHA": sha64})
    assert long_sha.returncode == 0, long_sha.stderr
    long_argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    assert long_argv[long_argv.index("--baseline-source") + 1] == sha64

    # Merge request whose base has no baseline, while the source branch adds one: the added file is ignored.
    _git(repo, home, "rm", "-q", BASELINE)
    base_without = _commit(repo, home, "remove baseline")
    _git(repo, home, "checkout", "-q", "-b", "pr-adds-baseline")
    _write(repo / BASELINE, json.dumps(_report("VULNERABLE", commit="pr000")) + "\n")
    head = _commit(repo, home, "add baseline")
    missing = run({"PROBEBOX_SHOULD_RUN": "true", "CI_PIPELINE_SOURCE": "merge_request_event",
                   "CI_MERGE_REQUEST_DIFF_BASE_SHA": base_without, "CI_COMMIT_SHA": head})
    assert missing.returncode == 0, missing.stderr
    argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    assert argv[argv.index("--baseline-source") + 1] == f"base-sha:{base_without}"
    assert (record / "baseline_content").read_text(encoding="utf-8").strip() == "missing"
    hostile = run({"PROBEBOX_SHOULD_RUN": "true", "CI_PIPELINE_SOURCE": "merge_request_event",
                   "CI_MERGE_REQUEST_DIFF_BASE_SHA": "-x;touch injected", "CI_COMMIT_SHA": head})
    assert hostile.returncode == 0
    argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    assert argv[argv.index("--baseline-source") + 1] == "base-sha:unknown"
    assert not (repo / "injected").exists() and base != main_tip


@needs_git
@needs_bash
def test_gitlab_decide_job_shell_isolates_and_replaces_a_seeded_dotenv(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    evil_dotenv = ("PROBEBOX_VERSION=0.0.0\nPROBEBOX_BASELINE_PATH=/etc/passwd\nPROBEBOX_FORCE_RUN=true\n"
                   "PROBEBOX_RESULTS_DIR=/\n")
    _write(repo / "probebox-decision.env", evil_dotenv)
    base = _commit(repo, home, "checked-in decision file")
    head = _branch(repo, home, "pr-skill", {"skills/agent.yaml": "changed\n"})
    marker = tmp_path / "shadowed.txt"
    for name in ("re.py", "subprocess.py"):
        _write(repo / name, f"import os\nopen({str(marker)!r}, 'a').write({name!r})\nraise ImportError('shadowed')\n")
    block = _gitlab()["probebox-decide"]["script"][0]
    python_dir = _python_shim(tmp_path / "python-bin")
    env = _git_env(home)
    env.update({
        "PATH": _bash_path(python_dir), "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_PROJECT_DIR": ".", "CI_MERGE_REQUEST_DIFF_BASE_SHA": base,
        "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA": head, "CI_COMMIT_SHA": "1" * 40,
        "PROBEBOX_PATHS": "", "PROBEBOX_BASE_SHA": base, "PROBEBOX_BEFORE_SHA": "", "PROBEBOX_AFTER_SHA": "1" * 40,
        "PROBEBOX_EVENT": "merge_request_event",
    })
    done = subprocess.run([_bash_bin(), "-c", block], cwd=repo, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    assert done.returncode == 0, done.stderr
    lines = (repo / "probebox-decision.env").read_text(encoding="utf-8").splitlines()
    assert lines == [
        "PROBEBOX_SHOULD_RUN=true",
        "PROBEBOX_REASON=1 of 1 changed file(s) are outside the documentation and license whitelist",
        "PROBEBOX_PATHS_MODE=default",
    ]
    assert "PROBEBOX_VERSION" not in "\n".join(lines) and not marker.exists()
    assert not list(repo.glob(".probebox-decision.*"))
    assert "**Result:** run" in done.stdout


@needs_git
@needs_bash
def test_gitlab_decide_job_falls_back_to_the_commit_sha_when_no_source_sha(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    head = _branch(repo, home, "pr-docs", {"README.md": "updated\n"})
    block = _gitlab()["probebox-decide"]["script"][0]
    python_dir = _python_shim(tmp_path / "python-bin")
    env = _git_env(home)
    env.update({
        "PATH": _bash_path(python_dir), "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_PROJECT_DIR": ".", "CI_MERGE_REQUEST_DIFF_BASE_SHA": base,
        "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA": "", "CI_COMMIT_SHA": head,
        "PROBEBOX_PATHS": "", "PROBEBOX_BASE_SHA": base, "PROBEBOX_BEFORE_SHA": "", "PROBEBOX_AFTER_SHA": "1" * 40,
        "PROBEBOX_EVENT": "merge_request_event",
    })
    done = subprocess.run([_bash_bin(), "-c", block], cwd=repo, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    assert done.returncode == 0, done.stderr
    values = dict(line.split("=", 1) for line in (repo / "probebox-decision.env").read_text(encoding="utf-8").splitlines())
    assert values == {
        "PROBEBOX_SHOULD_RUN": "false",
        "PROBEBOX_REASON": "all 1 changed file(s) are documentation or license files",
        "PROBEBOX_PATHS_MODE": "default",
    }
    assert "**Result:** skipped" in done.stdout and not list(repo.glob(".probebox-decision.*"))


@needs_git
@needs_bash
def test_gitlab_transitional_template_installs_the_pinned_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import probebox.ci_templates as ci_templates

    monkeypatch.setattr(ci_templates, "__version__", "1.8.4")
    pin = ci_templates.resolve_pin(None)
    config = yaml.safe_load(render("gitlab", pin))
    scan_script = config["probebox-scan"]["script"][0]
    repo, home, base = _repo(tmp_path)
    stubs = tmp_path / "stubs"
    _stub_python(stubs)
    record = tmp_path / "record"
    record.mkdir()
    variables = config["probebox-scan"]["variables"]
    env = _git_env(home)
    env.update({
        "PATH": _bash_path(stubs), "FAKE_RECORD": _msys_path(str(record)),
        "PROBEBOX_CONFIG": variables["PROBEBOX_CONFIG"], "PROBEBOX_RESULTS_DIR": variables["PROBEBOX_RESULTS_DIR"],
        "PROBEBOX_BASELINE_PATH": variables["PROBEBOX_BASELINE_PATH"],
        "PROBEBOX_ARCHIVE": variables["PROBEBOX_ARCHIVE"], "PROBEBOX_SHOULD_RUN": "true",
        "CI_PIPELINE_SOURCE": "push", "CI_COMMIT_SHA": base,
    })
    done = subprocess.run([_bash_bin(), "-c", scan_script], cwd=repo, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    assert done.returncode == 0, done.stderr
    pip_argv = (record / "pip_argv").read_text(encoding="utf-8").splitlines()
    assert pip_argv == ["-I", "-m", "pip", "install", "--quiet", ARCHIVE_URL]
    assert "PROBEBOX_VERSION" not in variables and "PROBEBOX_VERSION" not in pip_argv
    argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    assert argv[:4] == ["scan", "--config", "scan.yaml", "--no-dotenv"]
    assert (record / "argv").exists() and argv[argv.index("--fail-on-severity") + 1] == "high"
