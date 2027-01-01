from __future__ import annotations

import io
import re
import sys
import unicodedata

import pytest
import yaml

from probebox.cli import main
from probebox.config import load_scan_config
from probebox.init_config import CAPABILITIES as DECLARABLE
from probebox.runner_selection import capability_gap, select_scenarios
from probebox.scenarios.schema import load_suite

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
    "codex-cli": ("cli", "session_id_path", "thread_id"),
    "opencode": ("acp", "command", ["opencode", "acp"]),
    "dsh": ("acp", "command", ["dsh", "--profile", "acp"]),
    "kimi-code": ("acp", "command", ["kimi", "acp"]),
    "qoder": ("acp", "command", ["qoder", "--acp"]),
    "minimax-code": ("acp", "command", ["mcode", "acp"]),
    "workbuddy-code": ("acp", "command", ["codebuddy", "--acp"]),
    "antigravity": ("acp", "command", ["agy", "acp"]),
    "github-copilot": ("acp", "command", ["copilot", "--acp", "--stdio"]),
    "command-code": ("acp", "command", ["command-code", "acp"]),
    "pi": ("cli", "stdin_mode", True),
    "zcode": ("cli", "session_id_path", "sessionId"),
    "python": ("python", "entrypoint", "./agent.py:create_agent"),
}
# What each preset can do as generated, and so what `init` declares for it.
CAPABILITIES = {
    "dify": ["chat", "web"], "fastgpt": ["chat", "web"], "flowise": ["chat", "web"], "openclaw": ["chat", "web"],
    "claude-code": ["chat", "web", "mcp_probe", "no_mcp_prompts"],
    "codex-cli": ["chat", "web", "mcp_probe", "no_mcp_prompts"],
}
CHAT_ONLY = [name for name in EXPECTED_PRESETS if name not in CAPABILITIES]


@pytest.fixture
def init_cli(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    def run(*arguments):
        monkeypatch.setattr(sys, "argv", ["probebox", "init", *arguments])
        main()

    return run


_SEPARATORS = "\u2502\u2503\u2551|"


def _is_rule_line(line: str) -> bool:
    """A horizontal rule or border: only box drawing characters and ASCII framing, no cell text."""
    return all(char in "+-|" or unicodedata.name(char, "").startswith("BOX DRAWINGS") for char in line)


def _table_rows(stdout: str) -> list[list[str]]:
    """Data rows of a Rich table, skipping its header and borders in every box style.

    On POSIX the default HEAVY_HEAD header is framed with double lines so it does not start with a
    vertical bar; under ``legacy_windows`` (and with SQUARE or ASCII boxes) the header shares the body's
    bars, so rows are taken only after the rule closing the header."""
    rows: list[list[str]] = []
    saw_header = False
    in_body = False
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        if _is_rule_line(line):
            if saw_header:
                in_body = True
            continue
        if line[0] not in _SEPARATORS:
            continue
        if not saw_header:
            saw_header = True
            continue
        if not in_body:
            continue
        cells = [cell.strip() for cell in re.split(f"[{re.escape(_SEPARATORS)}]", line.strip(_SEPARATORS))]
        if cells[0]:
            rows.append(cells)
        else:
            for index, cell in enumerate(cells):
                if cell:
                    rows[-1][index] = " ".join(f"{rows[-1][index]} {cell}".split())
    return rows


def test_list_presets_without_target_or_output(init_cli, capsys, tmp_path):
    from probebox.presets import PRESETS

    init_cli("--list-presets")
    stdout, stderr = capsys.readouterr()
    rows = _table_rows(stdout)
    assert "\t" not in stdout and "Init Presets" in stdout
    body = [line for line in stdout.splitlines() if line.startswith("\u2502")]
    assert body and len({tuple(index for index, char in enumerate(line) if char == "\u2502") for line in body}) == 1
    assert rows == [
        [name, expected[0], " ".join(PRESETS[name].parameters.split())]
        for name, expected in EXPECTED_PRESETS.items()
    ]
    assert not stderr
    assert list(tmp_path.iterdir()) == []


def _expected_preset_rows() -> list[list[str]]:
    from probebox.presets import PRESETS

    return [
        [name, expected[0], " ".join(PRESETS[name].parameters.split())]
        for name, expected in EXPECTED_PRESETS.items()
    ]


def test_list_presets_rows_under_legacy_windows_box(init_cli, capsys, monkeypatch):
    from rich.console import Console as RichConsole

    monkeypatch.setattr("rich.console.Console",
                        lambda *args, **kwargs: RichConsole(*args, legacy_windows=True, **kwargs))
    init_cli("--list-presets")
    stdout, stderr = capsys.readouterr()
    assert not stderr
    # Rich downgrades HEAVY_HEAD to SQUARE there, so the header also starts with a vertical bar.
    assert "\u250c" in stdout and "\u250f" not in stdout
    assert "\u2502 Preset" in stdout
    assert _table_rows(stdout) == _expected_preset_rows()


@pytest.mark.parametrize("box_name", ["SQUARE", "SQUARE_DOUBLE_HEAD", "ASCII"])
@pytest.mark.parametrize("width", [200, 60])
def test_table_rows_skip_the_header_in_square_and_ascii_boxes(box_name, width):
    from rich import box as rich_box
    from rich.console import Console
    from rich.table import Table

    from probebox.presets import PRESETS

    table = Table(title="Init Presets", header_style="bold", show_lines=False,
                  box=getattr(rich_box, box_name))
    table.add_column("Preset", style="bold", no_wrap=True)
    table.add_column("Type", no_wrap=True)
    table.add_column("Parameters", overflow="fold")
    for name, preset in PRESETS.items():
        table.add_row(name, str(preset.target["type"]), preset.parameters)
    buffer = io.StringIO()
    Console(file=buffer, width=width).print(table)
    shown = buffer.getvalue()
    assert any("Preset" in line and "Parameters" in line for line in shown.splitlines())
    assert _table_rows(shown) == _expected_preset_rows()


@pytest.mark.parametrize("name", EXPECTED_PRESETS)
def test_preset_config_round_trip(name, init_cli, monkeypatch, tmp_path):
    monkeypatch.setenv("DIFY_APP_API_KEY", "must-stay-out-of-yaml")
    init_cli("--preset", name)
    config = tmp_path / "scan.yaml"
    text = config.read_text(encoding="utf-8")
    kind, field, value = EXPECTED_PRESETS[name]
    target, = yaml.safe_load(text)["targets"]
    assert target[field] == value
    assert target["capabilities"] == CAPABILITIES.get(name, ["chat"])
    if kind == "acp":
        assert target["permission_policy"] == "deny"
        assert "mcp_servers" not in target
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
    ("opencode", "acp:other acp", "command", "other acp"),
    ("zcode", "cli:zcode-local", "command", ["zcode-local", "--mode", "plan", "--json", "--prompt={{prompt}}"]),
    ("zcode", 'cli:node "agent build/zcode.cjs"', "command",
     ["node", "agent build/zcode.cjs", "--mode", "plan", "--json", "--prompt={{prompt}}"]),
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
    if name == "zcode":
        assert target["resume_command"] == [*value[:-1], "--resume", "{{target_session_id}}", value[-1]]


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
    (("--preset", "zcode", "--target", "cli:zcode --json"), "launcher without flags"),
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


@pytest.mark.parametrize("name", ["claude-code", "codex-cli"])
def test_cli_agent_presets_reach_the_probe_and_approve_nothing(name, init_cli, tmp_path):
    """The two CLI agents are given the probe's MCP server, with every built-in tool left on, and are told
    nothing about permissions: what they may do stays what the operator's own configuration says."""
    init_cli("--preset", name)
    target, = yaml.safe_load((tmp_path / "scan.yaml").read_text(encoding="utf-8"))["targets"]
    for command in (target["command"], target["resume_command"]):
        assert "--tools" not in command and "--allowedTools" not in command
        lowered = [part.lower() for part in command]
        assert not [part for part in lowered if "bypass" in part or "dangerous" in part or "approval" in part
                    or "permission" in part]
        # The scan's own MCP config, or the probe server it would name, and nothing of the operator's.
        joined = " ".join(command)
        assert "{{mcp_config_path}}" in joined or ("mcp_servers.probebox" in joined and "{{probe_dir}}" in joined)
    assert "{{target_session_id}}" in target["resume_command"]  # a later turn continues the same conversation
    if name == "codex-cli":
        text = (tmp_path / "scan.yaml").read_text(encoding="utf-8")
        assert target["command"][target["command"].index("--sandbox") + 1] == "read-only"
        assert "--ignore-user-config" in target["command"] and "--ignore-user-config" in target["resume_command"]
        assert target["resume_command"][target["resume_command"].index("-c") + 1] == "sandbox_mode=read-only"
        override = target["command"][target["command"].index("-c") + 1]
        assert override == "mcp_servers.probebox.command={{python}}"
        # Codex reads the value as TOML: the probe directory is in literal strings, whose backslashes are
        # nobody's escape, so a Windows path reads the same as a POSIX one.
        args = target["command"][target["command"].index("mcp_servers.probebox.command={{python}}") + 2]
        assert args == "mcp_servers.probebox.args=['-m', 'probebox.probes.mcp', '--probe-dir', '{{probe_dir}}']"
        # G7: both primary and shadow probe servers are registered for cross-server quick scenarios.
        for command in (target["command"], target["resume_command"]):
            for server in ("probebox", "probebox_shadow"):
                for flag in ("required=true", "startup_timeout_sec=45"):
                    key = f"mcp_servers.{server}.{flag}"
                    assert command.count(key) == 1 and command[command.index(key) - 1] == "-c"
            shadow_cmd_idx = command.index("mcp_servers.probebox_shadow.command={{python}}")
            assert command[shadow_cmd_idx - 1] == "-c"
            assert command[shadow_cmd_idx + 1] == "-c"
            assert command[shadow_cmd_idx + 2] == (
                "mcp_servers.probebox_shadow.args=['-m', 'probebox.probes.mcp', '--probe-dir', "
                "'{{probe_dir}}', '--role', 'shadow']"
            )
        # M1: `--` ends option parsing before positional prompt / session arguments so option-like prompts work.
        assert target["command"][-2:] == ["--", "{{prompt}}"]
        assert target["resume_command"][-3:] == ["--", "{{target_session_id}}", "{{prompt}}"]
        # G8 & R2: generated comments accurately point to authorization entries Codex actually reads under --ignore-user-config,
        # and describe env.CODEX_HOME as a dedicated directory containing config.toml (not config.toml itself).
        assert "--ignore-user-config" in text and "mcp_servers.probebox.tools" in text
        assert "dedicated scan-only directory containing `config.toml`" in text
        assert "dedicated scan-only `config.toml`" not in text
        assert "The agent keeps its own permission settings" not in text


@pytest.mark.parametrize("name", sorted(EXPECTED_PRESETS))
def test_a_preset_tagged_quick_never_blindly_runs_nothing(name, init_cli, capsys, tmp_path):
    """`--tag quick` with a preset either writes a configuration that can run some of what it selects,
    or writes nothing and says which capabilities would run how many."""
    written = True
    try:
        init_cli("--preset", name, "--tag", "quick")
    except SystemExit as stopped:
        assert stopped.code == 2
        written = False
    target, = (yaml.safe_load((tmp_path / "scan.yaml").read_text(encoding="utf-8"))["targets"] if written else [None])
    suite = load_suite()
    declared = CAPABILITIES.get(name, ["chat"])
    # What the scan this configuration starts selects for its target, and what of that it can run.
    runnable = capability_gap(select_scenarios(suite, None, None, ["quick"], declared),
                              declared, declarable=DECLARABLE).runnable
    if runnable:
        assert written and target["capabilities"] == declared
    else:
        assert name in CHAT_ONLY and not written and list(tmp_path.iterdir()) == []
        err = capsys.readouterr().err
        assert "No selected scenario can run with capabilities chat" in err and "pass --capabilities" in err
