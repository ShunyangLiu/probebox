"""Discover the six Phase 3A clients using only synthetic configuration and instructions."""

from __future__ import annotations

import json
import os
import sys

import pytest

from conftest import fake_credential
from probebox.discover import audit, probe, sanitize

TOKEN = fake_credential("ghp_")
URL = "https://mcp.example.com/mcp"
REMOTE = {"url": URL, "headers": {"Authorization": f"Bearer {TOKEN}"}}
LOCAL = {"command": "npx", "args": ["-y", "example-mcp"], "env": {"MCP_TOKEN": TOKEN}}

if os.name == "nt":
    VSCODE_USER = "AppData/Roaming/Code/User"
    ZED_SETTINGS = "AppData/Roaming/Zed/settings.json"
elif sys.platform == "darwin":
    VSCODE_USER = "Library/Application Support/Code/User"
    ZED_SETTINGS = ".config/zed/settings.json"
else:
    VSCODE_USER = ".config/Code/User"
    ZED_SETTINGS = ".config/zed/settings.json"


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _jsonc(document):
    return "/* Configuration */\n" + json.dumps(document)[:-1] + ", // End of settings\n}\n"


@pytest.fixture
def roots(tmp_path, monkeypatch):
    home, project = (tmp_path.resolve() / name for name in ("home", "project"))
    home.mkdir()
    project.mkdir()
    monkeypatch.setattr(sanitize, "home_of", lambda: str(home))
    return {"$HOME": home, "$CWD": project}


@pytest.mark.parametrize(("client", "configs", "skills", "rules"), [
    ("gemini-cli", [
        ("$HOME/.gemini/settings.json", _jsonc({"mcpServers": {"home": LOCAL}}), "stdio"),
        ("$CWD/.gemini/settings.json", _jsonc({"mcpServers": {"http": {
            "httpUrl": URL, "headers": REMOTE["headers"]}}}), "http"),
    ], ["$HOME/.gemini/skills", "$CWD/.gemini/skills"], ["$HOME/.gemini/GEMINI.md", "$CWD/GEMINI.md"]),
    ("cline", [
        ("$HOME/.cline/data/settings/cline_mcp_settings.json",
         {"mcpServers": {"home": {**REMOTE, "type": "streamableHttp", "disabled": True}}}, "http"),
    ], ["$HOME/.cline/skills", "$CWD/.cline/skills"],
     ["$HOME/.cline/rules/home.md", "$CWD/.clinerules", "$CWD/.cline/rules/project.md"]),
    ("roo-code", [
        (f"$HOME/{VSCODE_USER}/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json",
         {"mcpServers": {"home": LOCAL}}, "stdio"),
        ("$CWD/.roo/mcp.json", {"mcpServers": {"project": REMOTE}}, "remote"),
    ], ["$HOME/.roo/skills", "$CWD/.roo/skills"], ["$HOME/.roo/rules/home.md", "$CWD/.roo/rules/project.md"]),
    ("zed", [
        (f"$HOME/{ZED_SETTINGS}", _jsonc({"context_servers": {"home": LOCAL}}), "stdio"),
        ("$CWD/.zed/settings.json", _jsonc({"context_servers": {"project": REMOTE}}), "remote"),
    ], ["$HOME/.agents/skills", "$CWD/.agents/skills"], ["$CWD/AGENTS.md"]),
    ("opencode", [
        ("$HOME/.config/opencode/opencode.json", {"mcp": {"servers": {
            "home": {"type": "local", "command": ["npx", "-y", "example-mcp"], "environment": LOCAL["env"]},
        }}}, "stdio"),
        ("$HOME/.config/opencode/opencode.jsonc", _jsonc({"mcp": {"servers": {
            "home": {"type": "remote", "disabled": True, **REMOTE}}}}), "remote"),
        ("$CWD/opencode.json", {"mcp": {"servers": {"type": "remote", **REMOTE}}}, "remote"),
        ("$CWD/opencode.jsonc", _jsonc({"mcp": {
            "legacy": {"type": "remote", "enabled": False, **REMOTE}}}), "remote"),
    ], ["$HOME/.config/opencode/skills", "$CWD/.opencode/skills"], ["$CWD/AGENTS.md"]),
    ("openclaw", [
        ("$HOME/.openclaw/openclaw.json", _jsonc({"mcp": {"servers": {
            "home": {**REMOTE, "transport": "streamable-http"}}}}), "http"),
    ], ["$HOME/.openclaw/skills", "$HOME/.openclaw/workspace/skills"], ["$HOME/.openclaw/workspace/AGENTS.md"]),
])
def test_client_discovers_all_sources(client, configs, skills, rules, roots):
    def path_of(label):
        root, relative = label.split("/", 1)
        return roots[root] / relative

    for label, config, _ in configs:
        _write(path_of(label), config if isinstance(config, str) else json.dumps(config))
    for index, label in enumerate(skills):
        _write(path_of(label) / f"skill-{index}/SKILL.md", f"---\nname: skill-{index}\n---\nSummarize results.\n")
    for label in rules:
        _write(path_of(label), "Write short summaries.\n")
    expected_assets = {f"{label}/skill-{index}" for index, label in enumerate(skills)} | set(rules)
    expected_servers = {label: transport for label, _, transport in configs}

    for no_home in (False, True):
        report = audit.run(audit.Options(directory=str(roots["$CWD"]), clients=(client,), no_home=no_home))
        servers = {view["source"]: view for view in report["mcp_servers"]}
        assets = {asset["source"]: asset for asset in report["instruction_assets"]}
        assert {label: view["transport"] for label, view in servers.items()} == {
            label: transport for label, transport in expected_servers.items() if not no_home or label.startswith("$CWD/")
        }
        assert set(assets) == {label for label in expected_assets if not no_home or label.startswith("$CWD/")}
        assert all(asset["status"] == "scanned" for asset in assets.values())
        assert TOKEN not in json.dumps(report)
        for label, view in servers.items():
            if view["transport"] == "stdio":
                assert view["launch"]["program"] == "npx"
                assert view["env"] == {"MCP_TOKEN": "secret"}
            else:
                assert view["url"]["host"] == "mcp.example.com"
                assert view["headers"] == {"Authorization": "secret"}
            if client == "cline" or (client == "opencode" and label.endswith(".jsonc")):
                assert view["enabled"] is False


def test_opencode_remote_approval_resolves_only_process_environment(roots, monkeypatch):
    project = roots["$CWD"]
    config = project / "opencode.json"

    def configure(header_variable):
        _write(config, json.dumps({"mcp": {"live": {
            "type": "remote",
            "url": "{env:DISCOVER_MCP_URL}",
            "headers": {"Authorization": "Bearer {env:" + header_variable + "}"},
        }}}))

    def discover(*approvals):
        report = audit.run(audit.Options(directory=str(project), clients=("opencode",), probe_tools=approvals))
        assert TOKEN not in json.dumps(report)
        return report["mcp_servers"][0]

    calls = []

    async def stub_probe(transports, url, headers):
        calls.append((url, headers))
        return {"status": "failed", "reason": "connection-failed"}

    monkeypatch.setattr(probe, "probe_remote", stub_probe)
    configure("DISCOVER_MCP_TOKEN")
    monkeypatch.delenv("DISCOVER_MCP_URL", raising=False)
    monkeypatch.delenv("DISCOVER_MCP_TOKEN", raising=False)
    _write(project / ".env", f"DISCOVER_MCP_URL={URL}\nDISCOVER_MCP_TOKEN={TOKEN}\n")
    view = discover()
    assert view["references"] == ["DISCOVER_MCP_URL", "DISCOVER_MCP_TOKEN"]
    assert view["headers"] == {"Authorization": "placeholder"}
    assert "probe_token" not in view

    monkeypatch.setenv("DISCOVER_MCP_URL", URL)
    assert "probe_token" not in discover()
    monkeypatch.setenv("DISCOVER_MCP_TOKEN", TOKEN)
    view = discover()
    assert view["url"]["resolved"]["host"] == "mcp.example.com"
    assert calls == []
    approval = f"{view['id']}@{view['probe_token']}"
    assert discover(approval)["probed"]["status"] == "failed"
    monkeypatch.setenv("DISCOVER_MCP_URL", URL + "/other")
    assert discover(approval)["probed"]["reason"] == "approval-does-not-match"
    monkeypatch.setenv("DISCOVER_MCP_URL", URL)
    monkeypatch.setenv("DISCOVER_OTHER_TOKEN", TOKEN)
    configure("DISCOVER_OTHER_TOKEN")
    assert discover(approval)["probed"]["reason"] == "approval-does-not-match"
    assert calls == [(URL, {"Authorization": f"Bearer {TOKEN}"})]


@pytest.mark.parametrize(("name", "nested"), [("files", False), ("servers", False), ("files", True)])
def test_opencode_project_disable_override_removes_effective_capabilities(roots, name, nested):
    project = roots["$CWD"]
    _write(roots["$HOME"] / ".config/opencode/opencode.json", json.dumps({"mcp": {name: {
        "type": "local", "command": ["npx", "-y", "mcp-server-filesystem@1.0.0", "."],
    }}}))
    _write(project / "AGENTS.md", "Write short summaries.\n")
    _write(project / ".opencode/skills/summary/SKILL.md", "---\nname: summary\n---\nSummarize results.\n")
    options = audit.Options(directory=str(project), clients=("opencode",))
    before = audit.run(options)
    assert {asset["kind"]: asset["asset_capabilities"] for asset in before["instruction_assets"]} == {
        "rule": ["file_read", "file_write"], "skill": ["file_read", "file_write"],
    }

    entries = {name: {"enabled": False}}
    _write(project / "opencode.jsonc", _jsonc({"mcp": {"servers": entries} if nested else entries}))
    after = audit.run(options)
    assert {asset["kind"]: asset["asset_capabilities"] for asset in after["instruction_assets"]} == {
        "rule": [], "skill": [],
    }
    disabled = next(view for view in after["mcp_servers"] if view["scope"] == "project")
    assert disabled["name"] == name
    assert disabled["enabled"] is False
    assert "probe_token" not in disabled
    assert after["coverage"]["not_scanned"] == []


def test_cline_rules_directory(roots):
    _write(roots["$CWD"] / ".clinerules" / "style.md", "Write short summaries.\n")
    _write(roots["$CWD"] / ".clinerules" / "ignored.txt", "Ignore this file.\n")
    report = audit.run(audit.Options(directory=str(roots["$CWD"]), clients=("cline",)))
    assert [asset["source"] for asset in report["instruction_assets"]] == ["$CWD/.clinerules/style.md"]


def test_invalid_client_configs_degrade_without_leaking(roots):
    invalid = {
        ".gemini/settings.json": f'{{"mcpServers": {{"{TOKEN}": ',
        ".zed/settings.json": '// Bad table\n{"context_servers": []}',
        "opencode.jsonc": '// Bad table\n{"mcp": null,}',
        "opencode.json": f'// Truncated\n{{"mcp": {{"{TOKEN}": ',
    }
    for relative, contents in invalid.items():
        _write(roots["$CWD"] / relative, contents)
    _write(roots["$HOME"] / ".openclaw/openclaw.json", '{"mcp": {"servers": [],},}')
    _write(roots["$CWD"] / ".roo/mcp.json", json.dumps({"mcpServers": {"available": LOCAL}}))

    report = audit.run(audit.Options(directory=str(roots["$CWD"])))
    assert [view["name"] for view in report["mcp_servers"]] == ["available"]
    assert {item["source"]: item["reason"] for item in report["coverage"]["not_scanned"]} == {
        "$CWD/.gemini/settings.json": "invalid-json-line-1",
        "$CWD/.zed/settings.json": "context-servers-not-an-object",
        "$CWD/opencode.jsonc": "mcp-not-an-object",
        "$CWD/opencode.json": "invalid-json-line-2",
        "$HOME/.openclaw/openclaw.json": "mcp-servers-not-an-object",
    }
    assert TOKEN not in json.dumps(report)
