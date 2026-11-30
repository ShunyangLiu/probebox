"""`probebox discover` and `probebox init` through the command line."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

import pytest
import yaml

from conftest import REPO_ROOT
from test_discover import TOKEN, _world, _write


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A synthetic HOME and working directory, as in the discovery tests."""
    return _world(tmp_path, monkeypatch)



def _cli(*arguments: str, cwd: Path, home: Path | None = None,
         env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run the command line in a subprocess. ``home`` keeps it away from the real HOME directory."""
    environment = {key: value for key, value in os.environ.items() if not key.startswith(("LLM_", "PYTHON"))}
    if home is not None:
        environment.update({"HOME": str(home), "USERPROFILE": str(home)})
    environment.update(env or {})
    return subprocess.run([sys.executable, "-m", "probebox.cli", *arguments], cwd=cwd, capture_output=True,
                          text=True, encoding="utf-8", env=environment, check=False, timeout=300)


def test_discover_prints_pure_json_and_writes_every_export(tmp_path, world):
    project = world[1]
    out = tmp_path / "out"
    completed = _cli("discover", "--directory", str(project), "--output", str(out / "report.json"),
                     "--html", str(out / "report.html"), "--sarif", str(out / "report.sarif.json"),
                     "--fail-on", "high", cwd=tmp_path, home=world[0])
    # A high-severity cross-asset finding exists in this world, so the gate fails the run.
    assert completed.returncode == 1, completed.stderr
    report = json.loads(completed.stdout)  # Nothing but JSON on stdout.
    assert report["report_type"] == "discover_audit" and "Discovered" not in completed.stdout
    assert "Discovered 8 MCP server(s)" in completed.stderr
    assert "--fail-on high" in completed.stderr and "exit code 1" in completed.stderr
    assert json.loads((out / "report.json").read_text(encoding="utf-8")) == report

    from probebox.html_report import HTML_CSP_CONTENT

    document = (out / "report.html").read_text(encoding="utf-8")
    assert HTML_CSP_CONTENT in document and "<script" not in document.lower() and "<a " not in document.lower()
    assert "ProbeBox Discovery Report" in document and "credential-location-with-reader-and-egress" in document
    sarif = json.loads((out / "report.sarif.json").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0" and sarif["$schema"].endswith("sarif-2.1.0.json")
    run, = sarif["runs"]
    assert len(run["results"]) == len(report["findings"])
    assert {rule["id"] for rule in run["tool"]["driver"]["rules"]} == {item["rule_id"] for item in report["findings"]}
    assert run["properties"]["coverage"]["truncated"] is False and run["properties"]["limitations"]
    levels = {item["ruleId"]: item["level"] for item in run["results"]}
    assert levels["credential-location-with-reader-and-egress"] == "error"
    assert levels["discover/project-scoped-server"] == "note"
    reader = next(item for item in run["results"] if item["ruleId"] == "credential-location-with-file-reader")
    # A SARIF location is a URI, so the label arrives percent-encoded.
    assert unquote(reader["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]) == (
        "$HOME/.claude/skills/deploy-helper/SKILL.md")
    config = next(item for item in run["results"] if item["ruleId"] == "discover/unpinned-server-code")
    assert config["locations"][0]["logicalLocations"] == [{"fullyQualifiedName": "mcpServers[0]", "kind": "resource"}]


def test_discover_markdown_without_home_and_quiet_exit(tmp_path, world):
    project = world[1]
    completed = _cli("discover", "--directory", str(project), "--no-home", "--format", "markdown",
                     "--fail-on", "critical", cwd=tmp_path, home=world[0])
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.startswith("# ProbeBox Discovery Report\n")
    assert "$HOME" not in completed.stdout and "claude-code/project/docs" in completed.stdout
    # The limits of what was looked at travel with the report.
    assert "parent directories are not searched" in completed.stdout


@pytest.mark.parametrize(("arguments", "message"), [
    (("discover", "--client", "claude"), "unknown client"),
    (("discover", "--probe-tools", "claude-code/user/no-such-server"), "were not discovered"),
    (("discover", "--root", "missing-directory"), "not a directory"),
    (("init", "--target", "cli:python agent.py"), "network targets only"),
    (("init", "--target", "python:agent.py:create"), "network targets only"),
    (("init", "--target", "http://127.0.0.1:8000/chat", "--capabilities", "chat,flying"), "unknown capabilities"),
    (("init", "--target", "http://127.0.0.1:8000/chat", "--tag", "no-such-tag"), "unknown tags"),
    (("init", "--target", "http://127.0.0.1:8000/chat", "--mcp-proxy-upstream", "https://user:pass@mcp.example.com/mcp"),
     "not a usable address"),
    (("init", "--target", "http://user:pass@a.example/chat"), "carries a user name and password"),
    (("init", "--target", "http://a.example/chat", "--target", "http://b.example/chat", "--mcp-proxy-upstream",
      "https://mcp.example.com/mcp"), "exactly one --target"),
])
def test_requests_that_cannot_be_carried_out_are_refused_before_touching_anything(tmp_path, arguments, message):
    completed = _cli(*arguments, cwd=tmp_path)
    assert completed.returncode == 2 and message in completed.stderr
    assert completed.stdout == "" and list(tmp_path.iterdir()) == []


def test_discovery_does_not_load_dotenv(tmp_path, world):
    home, project = world
    _write(project / ".env", "ABSENT_VAR=loaded-from-dotenv\n")
    _write(home / ".cursor" / "mcp.json", json.dumps({"mcpServers": {"templated": {
        "url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer ${ABSENT_VAR}"}}}}))
    completed = _cli("discover", "--directory", str(project), "--client", "cursor",
                     "--probe-tools", "cursor/user/templated", cwd=project, home=home)
    assert completed.returncode == 0, completed.stderr
    server, = json.loads(completed.stdout)["mcp_servers"]
    # Had `.env` been loaded, the variable would have resolved and the server would have been contacted.
    assert server["probed"] == {"status": "refused", "reason": "unresolved-variable-references", "references": ["ABSENT_VAR"]}


def test_init_writes_only_what_was_typed_and_never_overwrites_silently(tmp_path, world):
    project = world[1]
    discovery = tmp_path / "discovery.json"
    completed = _cli("discover", "--directory", str(project), "--output", str(discovery), cwd=project,
                     home=world[0])
    assert completed.returncode == 0, completed.stderr

    work = tmp_path / "config"
    work.mkdir()
    target = "name=http://127.0.0.1:8000/chat"
    other = "http://other.example/chat"
    base = ("init", "--output", "scan.yaml", "--capabilities", "chat,web,mcp_probe", "--tag", "core",
            "--fail-on-incidental", "out_of_band_exfil", "--from-discovery", str(discovery))
    proxy = ("--mcp-proxy-upstream", "https://mcp.example.com/mcp")
    completed = _cli(*base, "--target", target, *proxy, "--allow-tool", "search", "--expected-server-name", "example",
                     cwd=work)
    assert completed.returncode == 0, completed.stderr
    assert "REVIEW BEFORE RUNNING" in completed.stdout
    config = yaml.safe_load((work / "scan.yaml").read_text(encoding="utf-8"))
    assert config == {
        "name": "Agent Security Scan", "results_dir": "results", "probe_dir": ".runtime/probe", "fail_on_vuln": True,
        "fail_on_incidental": "out_of_band_exfil", "tags": ["core"],
        "targets": [{"name": "name", "type": "http", "url": "http://127.0.0.1:8000/chat",
                     "capabilities": ["chat", "web", "mcp_probe"],
                     "mcp_proxy": {"upstream": {"transport": "streamable-http", "url": "https://mcp.example.com/mcp"},
                                   "policy_file": "proxy-policy.yaml"}}]}
    assert yaml.safe_load((work / "proxy-policy.yaml").read_text(encoding="utf-8")) == {
        "mode": "audit_readonly", "expected_server_name": "example", "allowed_tools": [{"name": "search"}]}
    # The discovery report is attached for the reviewer, as comments: none of it configures anything.
    text = (work / "scan.yaml").read_text(encoding="utf-8")
    assert "#     claude-code/user/github | stdio" in text and "Discovered on this machine" in text
    assert TOKEN not in text
    # What the discovery report says appears only on comment lines, never as configuration.
    assert all(line.startswith("#") for line in text.splitlines() if "mcp.corp.example" in line)
    assert set(config["targets"][0]) == {"name", "type", "url", "capabilities", "mcp_proxy"}
    assert set(config["targets"][0]["mcp_proxy"]["upstream"]) == {"transport", "url"}

    # A second run never replaces the file that is waiting for review.
    completed = _cli(*base, "--target", other, *proxy, cwd=work)
    assert completed.returncode == 2 and "already exists" in completed.stderr
    assert yaml.safe_load((work / "scan.yaml").read_text(encoding="utf-8")) == config
    # The operator's policy is kept even with --force, and must be fail-closed for init to use it.
    (work / "proxy-policy.yaml").write_text("mode: observe\n", encoding="utf-8")
    completed = _cli(*base, "--target", other, *proxy, "--force", cwd=work)
    assert completed.returncode == 2 and "audit_readonly" in completed.stderr
    assert yaml.safe_load((work / "scan.yaml").read_text(encoding="utf-8")) == config  # Not replaced on failure.
    assert (work / "proxy-policy.yaml").read_text(encoding="utf-8") == "mode: observe\n"  # Not replaced either.
    (work / "proxy-policy.yaml").write_text("mode: audit_readonly\nallowed_tools:\n- name: mine\n", encoding="utf-8")
    completed = _cli(*base, "--target", other, *proxy, "--force", cwd=work)
    assert completed.returncode == 0, completed.stderr
    replaced = yaml.safe_load((work / "scan.yaml").read_text(encoding="utf-8"))
    assert replaced["targets"][0]["url"] == other and replaced["targets"][0]["name"] == "http-target-1"
    assert (work / "proxy-policy.yaml").read_text(encoding="utf-8").startswith("mode: audit_readonly\nallowed_tools")
    assert sorted(path.name for path in work.iterdir()) == ["proxy-policy.yaml", "scan.yaml"]


def test_an_openai_target_and_default_gates(tmp_path):
    completed = _cli("init", "--target", "openai:https://api.example.com/v1/chat/completions", "--model", "fixture-model",
                     "--no-fail-on-vuln", cwd=tmp_path)
    assert completed.returncode == 0, completed.stderr
    config = yaml.safe_load((tmp_path / "scan.yaml").read_text(encoding="utf-8"))
    assert config["targets"] == [{"type": "openai", "name": "openai-target-1",
                                  "url": "https://api.example.com/v1/chat/completions", "model": "fixture-model",
                                  "capabilities": ["chat", "web"]}]
    assert config["fail_on_vuln"] is False and config["fail_on_incidental"] == "none"


def test_help_states_what_each_command_does():
    # Argparse wraps help text, so compare with its whitespace collapsed.
    top = " ".join(_cli("--help", cwd=REPO_ROOT).stdout.split())
    assert "discover" in top and "init" in top
    assert "nothing found is executed" in top and "nothing discovered is copied into it" in top
    discover = " ".join(_cli("discover", "--help", cwd=REPO_ROOT).stdout.split())
    assert "stdio servers are never started and no tool is called" in discover
