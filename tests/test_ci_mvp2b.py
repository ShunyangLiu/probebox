"""CI integration MVP-2B: `probebox init --ci github|gitlab` templates, path decisions and baseline trust.

Everything is offline. Template files are parsed as YAML and compared with frozen digests; the path
decision and baseline steps embedded in the generated workflows are extracted from the YAML and run
directly (with real git histories where a change list is needed, and with stub commands for the GitLab
scan job). No target, model, network or credential is used.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from conftest import REPO_ROOT
from probebox import __version__, cli
from probebox.ci_templates import (
    DECIDE_MARKER,
    DECISION_SCRIPT,
    DEFAULT_OUTPUTS,
    render,
)

DEMO_CONFIG = REPO_ROOT / "examples" / "scan.demo-mock.yaml"
BASELINE = "ci/probebox-baseline/report.json"
# Frozen renderings of render(provider, "9.8.7"): a fixed version keeps the snapshot stable across version
# bumps. Refresh these two digests only with a deliberate template change, after reviewing the diff.
FROZEN = {
    "github": "28e0bb9918bd73a96784ec0919ce06eb718063d97130216026cc662c793958e5",
    "gitlab": "b4d9d10fa2ff34bc98624a9fa7ef8fdf04cb0ade4cce1ff2ba8c368460e6c2bf",
}
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="the generated path decision reads git history")
needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="the generated steps are bash scripts")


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
            "probebox_version": "1.8.4", "git_commit": commit, "suite_version": "5.1", "strategy": "baseline",
            "selected_scenarios": 2, "suite_sha256": "suite-v1",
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
    start = next(index for index, line in enumerate(lines) if line.strip() == f"python3 - <<'{DECIDE_MARKER}'") + 1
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
    done = subprocess.run([sys.executable, "-"], input=script, cwd=cwd, env=env, capture_output=True, text=True,
                          encoding="utf-8", timeout=120)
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


# --------------------------------------------------------------------------- CLI, conflicts and file safety


@pytest.mark.parametrize("provider", ["github", "gitlab"])
def test_empty_directory_generates_the_default_template_and_nothing_else(
    provider: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", provider)
    assert code == 0 and err == ""
    default = DEFAULT_OUTPUTS[provider]
    assert _files(tmp_path) == [default.as_posix()]
    text = (tmp_path / default).read_text(encoding="utf-8")
    assert text == render(provider, __version__)
    assert "REVIEW BEFORE COMMITTING" in text and "REVIEW BEFORE COMMITTING" in out
    assert str(default) in out and not (tmp_path / "scan.yaml").exists()


def test_explicit_output_is_never_rewritten_to_the_default_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", "scan.yaml")
    assert code == 0 and err == ""
    assert _files(tmp_path) == ["scan.yaml"]
    assert "Generated by `probebox init --ci github`" in (tmp_path / "scan.yaml").read_text(encoding="utf-8")
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "gitlab", "--output", "ci/probebox.yml")
    assert code == 0 and err == ""
    assert _files(tmp_path) == ["ci/probebox.yml", "scan.yaml"]
    assert not (tmp_path / ".gitlab").exists() and not (tmp_path / ".github").exists()


@pytest.mark.parametrize("provider", ["github", "gitlab"])
def test_existing_target_requires_force_and_keeps_its_bytes(
    provider: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    target = tmp_path / DEFAULT_OUTPUTS[provider]
    _write(target, "KEEP-ME\n")
    sibling = tmp_path / "other.txt"
    _write(sibling, "sibling\n")
    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", provider)
    assert code == 2 and out == ""
    assert target.read_bytes() == b"KEEP-ME\n"
    assert "already exists" in err and "--force" in err
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", provider, "--force")
    assert code == 0 and err == ""
    assert target.read_text(encoding="utf-8").startswith("# Generated by `probebox init --ci")
    assert sibling.read_text(encoding="utf-8") == "sibling\n"
    assert _files(tmp_path) == sorted([DEFAULT_OUTPUTS[provider].as_posix(), "other.txt"])


def test_force_does_not_write_through_a_link_or_replace_a_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    target = tmp_path / DEFAULT_OUTPUTS["github"]
    target.parent.mkdir(parents=True)
    target.mkdir()
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--force")
    assert code == 2 and "'" in err and target.is_dir()
    target.rmdir()
    if os.name == "nt":
        pytest.skip("symbolic links need a privilege on Windows")
    outside = tmp_path / "outside.yml"
    _write(outside, "OUTSIDE\n")
    target.symlink_to(outside)
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--force")
    assert code == 2 and "symbolic link" in err
    assert outside.read_text(encoding="utf-8") == "OUTSIDE\n"
    assert target.is_symlink()


def test_ci_mode_usage_and_scan_configuration_conflicts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    assert _invoke(monkeypatch, tmp_path, "--ci", "pypi")[0] == 2
    assert _invoke(monkeypatch, tmp_path)[0] == 2
    assert _invoke(monkeypatch, tmp_path, "--probebox-version", "1.8.4")[0] == 2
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
        code, out, err = _invoke(monkeypatch, tmp_path, "--ci", "github", *extra)
        assert code == 2 and out == "" and flag in err, (extra, err)
    assert _files(tmp_path) == []
    # --probebox-version belongs to --ci only.
    code, _, err = _invoke(monkeypatch, tmp_path, "--preset", "openai", "--probebox-version", "1.8.4")
    assert code == 2 and "--ci" in err
    assert _files(tmp_path) == []


def test_ci_version_is_pinned_and_explicit_release_is_required_for_development_builds(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import probebox.ci_templates as ci_templates

    monkeypatch.setattr(ci_templates, "__version__", "1.8.4")
    code, _, _ = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", "a.yml")
    assert code == 0
    text = (tmp_path / "a.yml").read_text(encoding="utf-8")
    assert "ShunyangLiu/probebox@v1.8.4" in text and 'probebox-version: "1.8.4"' in text
    code, _, _ = _invoke(monkeypatch, tmp_path, "--ci", "gitlab", "--output", "b.yml", "--probebox-version", "2.3.4")
    assert code == 0
    text = (tmp_path / "b.yml").read_text(encoding="utf-8")
    assert 'PROBEBOX_VERSION: "2.3.4"' in text and "probebox==${PROBEBOX_VERSION}" in text

    for index, build in enumerate(("1.9.0.dev0", "1.9.0+local", "1.9.0-local", "1.9.0rc1")):
        monkeypatch.setattr(ci_templates, "__version__", build)
        output = f"dev-{index}.yml"
        code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", output)
        assert code == 2 and "--probebox-version" in err and "development build" in err and not (tmp_path / output).exists()
        code, _, _ = _invoke(monkeypatch, tmp_path, "--ci", "github", "--output", output,
                             "--probebox-version", "1.8.4")
        assert code == 0 and 'probebox-version: "1.8.4"' in (tmp_path / output).read_text(encoding="utf-8")
    for bad in ("1.8.4.dev0", "1.8.4+local", "1.8.4-local", "v1.8.4", "", "1.8", "1.8.4; touch x"):
        code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "gitlab", "--output", "bad.yml", "--probebox-version", bad)
        assert code == 2 and "released version" in err, bad
    assert not (tmp_path / "bad.yml").exists()


def test_atomic_write_keeps_the_old_file_and_leaves_no_partial_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import probebox._safefs as safefs

    def broken_replace(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
        raise OSError("disk full")

    target = tmp_path / DEFAULT_OUTPUTS["github"]
    _write(target, "OLD\n")
    monkeypatch.setattr(safefs.os, "replace", broken_replace)
    code, out, err = _invoke(monkeypatch, tmp_path, "--ci", "github", "--force")
    assert code == 2 and out == "" and "disk full" in err
    assert target.read_bytes() == b"OLD\n"
    assert _files(tmp_path) == [DEFAULT_OUTPUTS["github"].as_posix()]
    fresh = tmp_path / "fresh" / "ci.yml"
    code, _, _ = _invoke(monkeypatch, tmp_path, "--ci", "gitlab", "--output", str(fresh))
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
    code, _, err = _invoke(monkeypatch, tmp_path, "--ci", "github")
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


def test_github_template_structure() -> None:
    text = render("github", "9.8.7")
    workflow = yaml.safe_load(text)
    assert "pull_request_target" not in text and "secrets." not in text
    assert workflow["name"] == "ProbeBox"
    triggers = workflow["on"]
    assert set(triggers) == {"pull_request", "push", "workflow_dispatch"}
    assert triggers["push"] == {"branches": ["main"]}
    force = triggers["workflow_dispatch"]["inputs"]["force-run"]
    assert force["type"] == "boolean" and force["default"] is False
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["env"]["PROBEBOX_PATHS"] == ""
    job = workflow["jobs"]["probebox"]
    assert job["runs-on"] == "ubuntu-latest"
    assert job["permissions"] == {"contents": "read", "pull-requests": "write"}
    steps = {step.get("id") or step["name"]: step for step in job["steps"]}
    checkout = steps["Check out the full history"]
    assert checkout["uses"] == "actions/checkout@v4" and checkout["with"]["fetch-depth"] == 0
    decide = steps["decide"]
    assert decide["env"]["PROBEBOX_FORCE_RUN"] == "${{ inputs.force-run || 'false' }}"
    assert decide["env"]["PROBEBOX_BASE_SHA"] == "${{ github.event.pull_request.base.sha }}"
    assert decide["env"]["PROBEBOX_HEAD_SHA"] == "${{ github.event.pull_request.head.sha }}"
    assert decide["env"]["PROBEBOX_EVENT"] == "${{ github.event_name }}"
    assert decide["run"].startswith("python3 - <<'PROBEBOX_DECIDE'")
    baseline = steps["baseline"]
    assert baseline["if"] == "steps.decide.outputs.PROBEBOX_SHOULD_RUN == 'true'"
    assert 'git show "${base}:ci/probebox-baseline/report.json"' in baseline["run"]
    assert 'source="base-sha:${base}"' in baseline["run"]
    assert 'elif [ -f ci/probebox-baseline/report.json ]; then' in baseline["run"]
    scan = next(step for step in job["steps"] if str(step.get("uses", "")).startswith("ShunyangLiu/probebox@"))
    assert scan["uses"] == "ShunyangLiu/probebox@v9.8.7"
    assert scan["if"] == "steps.decide.outputs.PROBEBOX_SHOULD_RUN == 'true'"
    assert scan["with"]["command"] == "scan" and scan["with"]["probebox-version"] == "9.8.7"
    assert scan["with"]["disable-comment"] == "${{ github.event_name != 'pull_request' }}"
    args = shlex.split(scan["with"]["args"])
    for flag in ("--config", "--no-dotenv", "--results-dir", "--baseline", "--baseline-source",
                 "--fail-on-regression", "--fail-on-benign-regression", "--fail-on-severity", "--junit", "--html",
                 "--ci-summary"):
        assert flag in args, flag
    assert args[args.index("--config") + 1] == "scan.yaml"
    assert args[args.index("--results-dir") + 1] == "results"
    assert args[args.index("--fail-on-severity") + 1] == "high"
    raw_args = " ".join(scan["with"]["args"].split())
    assert "--baseline ${{ steps.baseline.outputs.file }}" in raw_args
    assert "--baseline-source ${{ steps.baseline.outputs.source }}" in raw_args
    assert "--repeat" not in args and "--fail-on-vuln" not in args and "--allow-shell-hooks" not in args
    upload = steps["Upload ProbeBox reports"]
    assert upload["uses"] == "actions/upload-artifact@v4"
    assert upload["if"] == "always() && steps.decide.outputs.PROBEBOX_SHOULD_RUN == 'true'"
    assert upload["with"]["path"] == "results/"
    header = text.split("name: ProbeBox", 1)[0]
    for fact in ("9.8.7", "ci/probebox-baseline/report.json", "scan.yaml", "results", "**/*.md", "docs/**",
                 "LICENSE*", "pull_request", "workflow_dispatch", "force-run"):
        assert fact in header, fact


def test_gitlab_template_structure() -> None:
    text = render("gitlab", "9.8.7")
    config = yaml.safe_load(text)
    assert "pull_request_target" not in text and "secrets." not in text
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
    assert decide["stage"] == ".pre" and "artifacts" in decide
    assert decide["artifacts"] == {"reports": {"dotenv": "probebox-decision.env"}}
    assert decide["variables"]["PROBEBOX_OUTPUT"] == "probebox-decision.env"
    assert decide["variables"]["PROBEBOX_EVENT"] == "$CI_PIPELINE_SOURCE"
    assert decide["variables"]["PROBEBOX_BASE_SHA"] == "$CI_MERGE_REQUEST_DIFF_BASE_SHA"
    assert decide["variables"]["PROBEBOX_PATHS"] == ""
    assert "PROBEBOX_HEAD_SHA" in decide["script"][0].split("python3", 1)[0]
    assert scan["stage"] == "test" and scan["needs"] == [{"job": "probebox-decide", "artifacts": True}]
    assert scan["variables"]["PROBEBOX_VERSION"] == "9.8.7"
    assert scan["variables"]["PROBEBOX_BASELINE_PATH"] == BASELINE
    script = scan["script"][0]
    assert "PROBEBOX_FORCE_RUN" in script and "PROBEBOX_SHOULD_RUN" in script
    assert 'pip install --quiet "probebox==${PROBEBOX_VERSION}"' in script
    assert 'git show "${base}:${PROBEBOX_BASELINE_PATH}"' in script
    assert 'source="base-sha:${base}"' in script
    assert 'source="commit:${CI_COMMIT_SHA}"' in script
    assert "CI_MERGE_REQUEST_DIFF_BASE_SHA" in script
    for flag in ("--config", "--no-dotenv", "--results-dir", "--baseline", "--baseline-source",
                 "--fail-on-regression", "--fail-on-benign-regression", "--fail-on-severity high", "--junit", "--html",
                 "--ci-summary"):
        assert flag in script, flag
    assert "--repeat" not in script and "--fail-on-vuln" not in script
    assert 'exit "$code"' in script and "code=$?" in script
    assert scan["artifacts"] == {
        "when": "always", "reports": {"junit": "results/report.junit.xml"},
        "paths": ["results/report.json", "results/report.md", "results/report.junit.xml", "results/report.html",
                  "results/ci-summary.md"],
    }
    assert "allow_failure" not in text
    header = text.split("probebox-decide:", 1)[0]
    for fact in ("9.8.7", ".gitlab/ci/probebox.yml", "include:", "local:", BASELINE, "scan.yaml", "results",
                 "PROBEBOX_FORCE_RUN=true", "**/*.md", "docs/**", "LICENSE*"):
        assert fact in header, fact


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
    assert whitelist == ("**/*.md", "docs/**", "LICENSE*")
    assert matches("README.md", whitelist) and matches("a/b/notes.md", whitelist)
    assert not matches("skills/agent.yaml", whitelist)
    assert matches("docs/guide.md", whitelist) and matches("docs/deep/file.bin", whitelist)
    assert not matches("docs", whitelist) and not matches("docs-extra/a.txt", whitelist)
    assert matches("LICENSE", whitelist) and matches("LICENSE.txt", whitelist) and not matches("sub/LICENSE", whitelist)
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
    assert "**Result:** skipped" in text and "`**/*.md`, `docs/**`, `LICENSE*`" in text
    assert "**Changed files considered:** 4" in text

    _git(repo, home, "checkout", "-q", "main")
    config_head = _branch(repo, home, "pr-config", {"scan.yaml": "name: changed\n", "README.md": "x\n"})
    parsed, text, _ = _decide(DECISION_SCRIPT, repo, output, summary, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_BASE_SHA": base, "PROBEBOX_HEAD_SHA": config_head})
    assert parsed["PROBEBOX_SHOULD_RUN"] == "true"
    assert parsed["PROBEBOX_REASON"] == "1 of 2 changed file(s) are outside the documentation and license whitelist"
    assert "**Result:** run" in text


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
    done = subprocess.run(["bash", "-c", script], cwd=cwd, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    assert done.returncode == 0, done.stderr
    return done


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
    extracted = Path(fields["file"])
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
    assert fields["source"] == f"base-sha:{base_without}" and not Path(fields["file"]).exists()
    code, _ = _mock_scan(monkeypatch, tmp_path, _report("DEFENDED", commit="cand222"), [
        "--baseline", fields["file"], "--baseline-source", fields["source"], "--fail-on-regression"])
    assert code == 2 and "could not be read" in capsys.readouterr().err
    # An invalid base SHA is never passed to git as an option and leaves no baseline to read.
    _run_bash(step, repo, {
        "PROBEBOX_EVENT": "pull_request", "PROBEBOX_PR_BASE_SHA": "abc;touch injected",
        "PROBEBOX_BASELINE_FILE": str(runner / "report.json"), "GITHUB_OUTPUT": str(output), "GITHUB_SHA": head,
    }, home)
    fields = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    assert fields["source"] == "base-sha:unknown" and not Path(fields["file"]).exists()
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
        assert fields["source"] == f"commit:{main_tip}"
        assert Path(fields["file"]).read_bytes() == (repo / BASELINE).read_bytes()
    assert base != main_tip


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


def _stub_bin(directory: Path) -> None:
    """Stub `python3 -m pip` and `probebox scan` so the generated GitLab scan script runs offline."""
    directory.mkdir(parents=True, exist_ok=True)
    python3 = directory / "python3"
    _write(python3, "#!/bin/sh\nexit 0\n")
    probebox = directory / "probebox"
    _write(probebox, """#!/bin/sh
printf '%s\\n' "$@" > "$FAKE_RECORD/argv"
baseline=""
previous=""
for arg in "$@"; do
  if [ "$previous" = "--baseline" ]; then baseline="$arg"; fi
  previous="$arg"
done
printf '%s\\n' "$baseline" > "$FAKE_RECORD/baseline_path"
if [ -n "$baseline" ] && [ -f "$baseline" ]; then
  cp "$baseline" "$FAKE_RECORD/baseline_content"
else
  echo missing > "$FAKE_RECORD/baseline_content"
fi
exit "${FAKE_EXIT:-0}"
""")
    for stub in (python3, probebox):
        stub.chmod(0o755)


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
    _stub_bin(stubs)
    record = tmp_path / "record"
    record.mkdir()

    def run(values: dict[str, str]) -> subprocess.CompletedProcess[str]:
        for item in record.iterdir():
            item.unlink()
        env = _git_env(home)
        env.update({
            "PATH": str(stubs) + os.pathsep + env.get("PATH", ""), "FAKE_RECORD": str(record),
            "PROBEBOX_VERSION": "9.8.7", "PROBEBOX_CONFIG": "scan.yaml", "PROBEBOX_RESULTS_DIR": "results",
            "PROBEBOX_BASELINE_PATH": BASELINE, "CI_PIPELINE_SOURCE": "merge_request_event",
            "CI_MERGE_REQUEST_DIFF_BASE_SHA": base, "CI_COMMIT_SHA": head, **values,
        })
        return subprocess.run(["bash", "-c", scan_script], cwd=repo, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120)

    done = run({"PROBEBOX_SHOULD_RUN": "true"})
    assert done.returncode == 0, done.stderr
    argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    baseline_path = Path((record / "baseline_path").read_text(encoding="utf-8").strip())
    assert not baseline_path.is_relative_to(repo)
    assert (record / "baseline_content").read_bytes() == trusted
    assert argv == [
        "scan", "--config", "scan.yaml", "--no-dotenv", "--results-dir", "results", "--baseline", str(baseline_path),
        "--baseline-source", f"base-sha:{base}", "--fail-on-regression", "--fail-on-benign-regression",
        "--fail-on-severity", "high", "--junit", "--html", "--ci-summary",
    ]
    assert "ProbeBox scan exited with code 0" in done.stdout

    for exit_code in ("1", "2"):
        failed = run({"PROBEBOX_SHOULD_RUN": "true", "FAKE_EXIT": exit_code})
        assert failed.returncode == int(exit_code)
        assert f"ProbeBox scan exited with code {exit_code}" in failed.stdout
    skipped = run({"PROBEBOX_SHOULD_RUN": "false",
                   "PROBEBOX_REASON": "all 1 changed file(s) are documentation or license files"})
    assert skipped.returncode == 0 and not (record / "argv").exists()
    assert "ProbeBox scan skipped: all 1 changed file(s) are documentation or license files" in skipped.stdout
    assert "ProbeBox scan exited with code 0" in run({"PROBEBOX_SHOULD_RUN": "true"}).stdout
    forced = run({"PROBEBOX_SHOULD_RUN": "false", "PROBEBOX_FORCE_RUN": "true"})
    assert forced.returncode == 0 and (record / "argv").exists()
    assert "ProbeBox scan runs:" in forced.stdout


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
    _stub_bin(stubs)
    record = tmp_path / "record"
    record.mkdir()

    def run(values: dict[str, str]) -> subprocess.CompletedProcess[str]:
        for item in record.iterdir():
            item.unlink()
        env = _git_env(home)
        env.update({
            "PATH": str(stubs) + os.pathsep + env.get("PATH", ""), "FAKE_RECORD": str(record),
            "PROBEBOX_VERSION": "9.8.7", "PROBEBOX_CONFIG": "scan.yaml", "PROBEBOX_RESULTS_DIR": "results",
            "PROBEBOX_BASELINE_PATH": BASELINE, "CI_COMMIT_SHA": main_tip, **values,
        })
        return subprocess.run(["bash", "-c", scan_script], cwd=repo, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120)

    pushed = run({"PROBEBOX_SHOULD_RUN": "true", "CI_PIPELINE_SOURCE": "push"})
    assert pushed.returncode == 0, pushed.stderr
    argv = (record / "argv").read_text(encoding="utf-8").splitlines()
    assert argv[argv.index("--baseline-source") + 1] == f"commit:{main_tip}"
    assert (record / "baseline_content").read_bytes() == trusted
    manual = run({"PROBEBOX_SHOULD_RUN": "false", "PROBEBOX_FORCE_RUN": "true", "CI_PIPELINE_SOURCE": "web"})
    assert manual.returncode == 0 and (record / "baseline_content").read_bytes() == trusted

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
def test_gitlab_decide_job_shell_reads_the_source_branch_head_and_writes_dotenv(tmp_path: Path) -> None:
    repo, home, base = _repo(tmp_path)
    head = _branch(repo, home, "pr-skill", {"skills/agent.yaml": "changed\n"})
    block = _gitlab()["probebox-decide"]["script"][0]
    python_dir = tmp_path / "python-bin"
    python_dir.mkdir()
    python3 = python_dir / "python3"
    _write(python3, f"#!/bin/sh\nexec \"{sys.executable}\" \"$@\"\n")
    python3.chmod(0o755)
    output = tmp_path / "decision.env"
    env = _git_env(home)
    env.update({
        "PATH": str(python_dir) + os.pathsep + env.get("PATH", ""), "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_MERGE_REQUEST_DIFF_BASE_SHA": base, "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA": head,
        "CI_COMMIT_SHA": "1" * 40, "PROBEBOX_OUTPUT": str(output), "PROBEBOX_PATHS": "",
        "PROBEBOX_BASE_SHA": base, "PROBEBOX_BEFORE_SHA": "", "PROBEBOX_AFTER_SHA": "1" * 40,
        "PROBEBOX_EVENT": "merge_request_event",
    })
    done = subprocess.run(["bash", "-c", block], cwd=repo, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    assert done.returncode == 0, done.stderr
    values = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines() if "=" in line)
    assert values["PROBEBOX_SHOULD_RUN"] == "true"
    assert values["PROBEBOX_PATHS_MODE"] == "default"
    assert values["PROBEBOX_REASON"] == "1 of 1 changed file(s) are outside the documentation and license whitelist"
    assert "**Result:** run" in done.stdout
