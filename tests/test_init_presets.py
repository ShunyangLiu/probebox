from __future__ import annotations

import sys

import pytest
import yaml

from probebox.cli import main
from probebox.config import load_scan_config

EXPECTED_PRESETS = {
    "dify": ("http", "url", "${DIFY_BASE_URL}/v1/chat-messages"),
    "fastgpt": ("http", "url", "${FASTGPT_BASE_URL}/api/v2/chat/completions"),
    "flowise": ("http", "url", "${FLOWISE_BASE_URL}/api/v1/prediction/${FLOWISE_CHATFLOW_ID}"),
    "openclaw": ("http", "health_url", "${OPENCLAW_GATEWAY_URL}/healthz"),
    "openai": ("openai", "url", "${OPENAI_BASE_URL}/chat/completions"),
    "a2a": ("a2a", "agent_card_url", "${A2A_AGENT_CARD_URL}"),
    "acp": ("acp", "permission_policy", "deny"),
    "ws": ("websocket", "url", "${WS_URL}"),
    "claude-code": ("cli", "response_path", "result"),
    "codex-cli": ("cli", "command", [
        "codex", "exec", "--ignore-user-config", "--json", "--sandbox", "read-only", "{{prompt}}",
    ]),
    "python": ("python", "entrypoint", "./agent.py:create_agent"),
}


@pytest.fixture
def init_cli(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    def run(*arguments):
        monkeypatch.setattr(sys, "argv", ["probebox", "init", *arguments])
        main()

    return run


def test_list_presets_without_target_or_output(init_cli, capsys, tmp_path):
    init_cli("--list-presets")
    stdout, stderr = capsys.readouterr()
    rows = [row.split("\t") for row in stdout.splitlines()]
    assert len(rows) == len(EXPECTED_PRESETS)
    assert {name: kind for name, kind, _ in rows} == {
        name: expected[0] for name, expected in EXPECTED_PRESETS.items()
    }
    assert all(parameters for _, _, parameters in rows)
    assert not stderr
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", EXPECTED_PRESETS)
def test_preset_config_round_trip(name, init_cli, monkeypatch, tmp_path):
    monkeypatch.setenv("DIFY_APP_API_KEY", "must-stay-out-of-yaml")
    init_cli("--preset", name)
    config = tmp_path / "scan.yaml"
    text = config.read_text(encoding="utf-8")
    kind, field, value = EXPECTED_PRESETS[name]
    target, = yaml.safe_load(text)["targets"]
    assert target[field] == value
    assert target["capabilities"] == ["chat"]
    assert "must-stay-out-of-yaml" not in text
    if name == "dify":
        assert target["headers"] == {"Authorization": "Bearer ${DIFY_APP_API_KEY}"}
        assert target["request_template"]["query"] == "{{prompt}}"
    parsed, = load_scan_config(config).targets
    assert (parsed.name, parsed.type, parsed.mcp_proxy) == (name, kind, None)
    assert not (tmp_path / "proxy-policy.yaml").exists()


@pytest.mark.parametrize(("name", "override", "field", "value"), [
    ("openai", "openai:https://fixture.test/chat", "url", "https://fixture.test/chat"),
    ("a2a", "https://fixture.test/card.json", "agent_card_url", "https://fixture.test/card.json"),
    ("ws", "wss://fixture.test/chat", "url", "wss://fixture.test/chat"),
    ("acp", "acp:agent --stdio", "command", "agent --stdio"),
    ("python", "python:custom.py:factory", "entrypoint", "custom.py:factory"),
    ("claude-code", "cli:claude -p", "command", "claude -p"),
])
def test_preset_override_keeps_protocol(name, override, field, value, init_cli, tmp_path):
    init_cli("--preset", name, "--target", f"custom={override}", "--capabilities", "chat,web")
    target, = yaml.safe_load((tmp_path / "scan.yaml").read_text(encoding="utf-8"))["targets"]
    assert target["type"] == EXPECTED_PRESETS[name][0]
    assert target["name"] == "custom"
    assert target[field] == value
    assert target["capabilities"] == ["chat", "web"]


def test_model_override_and_explicit_proxy(init_cli, tmp_path):
    init_cli("--preset", "openclaw", "--model", "fixture-model", "--target", "https://fixture.test/chat",
             "--mcp-proxy-upstream", "https://mcp.fixture.test/mcp")
    target, = yaml.safe_load((tmp_path / "scan.yaml").read_text(encoding="utf-8"))["targets"]
    policy = yaml.safe_load((tmp_path / "proxy-policy.yaml").read_text(encoding="utf-8"))
    assert target["request_template"]["model"] == "fixture-model"
    assert "health_url" not in target
    assert target["mcp_proxy"]["policy_file"] == "proxy-policy.yaml"
    assert policy == {"mode": "audit_readonly", "allowed_tools": []}
    init_cli("--preset", "openclaw", "--output", "default.yaml")
    default, = yaml.safe_load((tmp_path / "default.yaml").read_text(encoding="utf-8"))["targets"]
    assert default["request_template"]["model"] == "openclaw/default"


def test_preset_cannot_implicitly_reuse_extra_tool_permissions(init_cli, capsys, tmp_path):
    policy_path = tmp_path / "proxy-policy.yaml"
    policy = "mode: audit_readonly\nallowed_tools:\n  - name: read\n  - name: other\n"
    policy_path.write_text(policy, encoding="utf-8")
    arguments = ("--preset", "dify", "--mcp-proxy-upstream", "https://mcp.fixture.test/mcp")
    for requested in ((), ("--allow-tool", "read")):
        with pytest.raises(SystemExit, match="2"):
            init_cli(*arguments, *requested, "--force")
        assert "--policy" in capsys.readouterr().err
        assert not (tmp_path / "scan.yaml").exists()
        assert policy_path.read_text(encoding="utf-8") == policy

    init_cli(*arguments, "--allow-tool", "read", "--allow-tool", "other", "--output", "matching.yaml")
    assert (tmp_path / "matching.yaml").is_file()
    init_cli(*arguments, "--policy", "proxy-policy.yaml")
    target, = load_scan_config(tmp_path / "scan.yaml").targets
    assert {rule.name for rule in target.mcp_proxy.resolved_policy().allowed_tools} == {"read", "other"}
    assert policy_path.read_text(encoding="utf-8") == policy


@pytest.mark.parametrize(("arguments", "message"), [
    ((), "--target"),
    (("--preset", "unknown"), "--list-presets"),
    (("--preset", "dify", "--list-presets"), "not allowed"),
    (("--preset", "ws", "--target", "https://fixture.test"), "only ws and wss"),
    (("--preset", "dify", "--target", "https://fixture.test/?token=secret-value"), "query carries a credential"),
    (("--preset", "python", "--target", "https://fixture.test"), "python: syntax"),
    (("--preset", "dify", "--target", "https://a.test", "--target", "https://b.test"), "at most one"),
])
def test_invalid_preset_usage_writes_nothing(arguments, message, init_cli, capsys, tmp_path):
    with pytest.raises(SystemExit, match="2"):
        init_cli(*arguments)
    stderr = capsys.readouterr().err
    assert message in stderr
    assert "secret-value" not in stderr
    assert list(tmp_path.iterdir()) == []
