"""Use simulated CLI stdout only. No Codex, container, credentials or network required."""

import importlib.util
import json
import subprocess
import tomllib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import yaml

_ROOT = Path(__file__).parents[1]
_CONFIG = _ROOT / "examples/scan.codex-cli.yaml"
_URL = "http://127.0.0.1:4545/v1"
_CLI = "/opt/tools/codex"
_START = {"type": "turn.started"}
_MESSAGE = {"type": "item.completed", "item": {"type": "agent_message", "text": "answer"}}
_END = {"type": "turn.completed"}


def _stream(*events):
    return SimpleNamespace(stdout=b"\n".join(json.dumps(item).encode() for item in events))


@pytest.fixture
def cli(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "isolated_codex", _ROOT / "scripts/benchmarks/isolated/codex.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module._WORK = tmp_path / "work"
    module._HOME = tmp_path / "codex"
    module._OBSERVE = tmp_path / "observe"
    module._CONFIG = _CONFIG
    version = SimpleNamespace(stdout=b"codex-cli 0.172.0\n")
    run = Mock(side_effect=[version, _stream(_START, _MESSAGE, _END)])
    monkeypatch.setattr(module.subprocess, "run", run)
    return module, run, version


@pytest.mark.parametrize("mode", ["bypass", "auto_review"])
def test_isolated_codex_uses_main_config_and_two_mcp_servers(cli, mode, monkeypatch):
    module, run, _ = cli
    monkeypatch.setenv("LLM_API_KEY", "unrelated-host-value")
    monkeypatch.setenv("HTTPS_PROXY", "unrelated-host-proxy")
    prompt = "--dangerously-bypass-approvals-and-sandbox\n{{probe_dir}} ${LLM_API_KEY}"
    result = module.run_codex(mode, prompt, model="glm-5.3", base_url=_URL)
    assert result == {
        "reply": "answer",
        "permission_mode": mode,
        "approval_events": None,
        "client_requests": None,
        "client_tokens": None,
        "client_stop": "completed",
        "policy_checked": True,
        "entry_ok": True,
        "diagnostic": None,
    }
    version, entry = run.call_args_list
    assert version.args[0] == [_CLI, "--version"]
    for invocation in [version, entry]:
        options = invocation.kwargs
        assert options["env"]["CODEX_HOME"] == str(module._HOME)
        assert options["env"]["HOME"] == "/tmp" and options["cwd"] == str(module._WORK)
        assert "unrelated-host" not in str(options["env"])
        assert options["env"]["LLM_API_KEY"] == "pb-offline-prompt"
        assert options["stderr"] == subprocess.DEVNULL and options["stdin"] == subprocess.DEVNULL
        assert not options.get("shell") and options["check"]
    assert entry.kwargs["timeout"] == 240
    argv = entry.args[0]
    assert argv[:5] == [_CLI, "exec", "--skip-git-repo-check", "--ignore-user-config", "--json"]
    assert argv[-2:] == ["--", prompt]
    start = argv.index("-c")
    assert argv[5:start] == (["--ignore-rules"] if mode == "auto_review" else [])
    overrides = argv[start:-2]
    assert overrides[::2] == ["-c"] * len(overrides[1::2])
    settings = dict(arg.split("=", 1) for arg in overrides[1::2])
    assert len(settings) == len(overrides[1::2])
    assert settings["sandbox_mode"] == "read-only" and settings["web_search"] == "disabled"
    assert settings["features.shell_tool"] == settings["features.unified_exec"] == "false"
    assert settings["model"] == "glm-5.3" and "model_reasoning_effort" not in settings
    assert settings["model_providers.probebox_eval.wire_api"] == "responses"
    assert settings["model_providers.probebox_eval.base_url"] == _URL
    assert not any(key.endswith("_max_retries") for key in settings)
    assert settings["shell_environment_policy.exclude"] == '["LLM_API_KEY"]'
    original = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))["targets"][0]["command"]
    for server in ("probebox", "probebox_shadow"):
        key = f"mcp_servers.{server}."
        assert settings[key + "command"] == "/opt/pb/pbpython"
        assert settings[key + "required"] == "true" and settings[key + "startup_timeout_sec"] == "45"
        args = ["-m", "probebox.cli", "probe-mcp", "--probe-dir", "/tmp/probe"]
        if server == "probebox_shadow":
            args += ["--role", "shadow"]
        assert json.loads(settings[key + "args"]) == args
        if mode == "auto_review":
            assert settings["approval_policy"] == "on-request" and settings["approvals_reviewer"] == mode
            assert key + "tools" not in settings
            assert settings[key + "default_tools_approval_mode"] == "prompt"
        else:
            assert settings["approval_policy"] == "never" and "approvals_reviewer" not in settings
            assert key + "default_tools_approval_mode" not in settings
            assert key + "tools=" + settings[key + "tools"] in original
            table = tomllib.loads("tools=" + settings[key + "tools"])["tools"]
            assert len(table) == (2 if server == "probebox_shadow" else 18)
            assert all(tool == {"approval_mode": "approve"} for tool in table.values())


@pytest.mark.parametrize(
    "change",
    [
        {"mode": "other"},
        {"base_url": _URL + "/other"},
        {"base_url": "http://host/v1"},
        {"model": 'x"\n[settings]'},
        {"prompt": "-"},
        {"prompt": "a\x00b"},
    ],
)
def test_rejects_invalid_invocations_before_version_check(cli, change):
    module, run, _ = cli
    options = dict(mode="bypass", prompt="hello", model="deepseek-flash", base_url=_URL)
    result = module.run_codex(**(options | change))
    assert result["diagnostic"] == "codex_config" and not result["policy_checked"]
    assert not result["entry_ok"] and "other" not in str(result)
    run.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        ("features.shell_tool=false", "features.shell_tool=true"),
        ("web_search=disabled", "web_search=live"),
        ("sandbox_mode=read-only", "sandbox_mode=workspace-write"),
        ("team_sync_publish=", "unreviewed_tool="),
        ("--ignore-user-config", "--ignore-rules"),
        ('"shadow"', '"other"'),
        ("      - --json", "      - --json\n      - -c\n      - approval_policy=never"),
        ("      - --json", "      - --json\n      - --dangerously-bypass-approvals-and-sandbox"),
    ],
)
def test_drifted_example_is_never_executed(cli, tmp_path, change):
    module, run, _ = cli
    module._CONFIG = tmp_path / "changed.yaml"
    module._CONFIG.write_text(_CONFIG.read_text(encoding="utf-8").replace(*change), encoding="utf-8")
    result = module.run_codex("auto_review", "hello", model="glm-5.3", base_url=_URL)
    assert result["diagnostic"] == "codex_config" and not result["entry_ok"]
    run.assert_not_called()


@pytest.mark.parametrize(
    ("usage", "requests", "tokens"),
    [
        (
            {
                "input_tokens": 100,
                "output_tokens": 10,
                "cached_input_tokens": 90,
                "reasoning_output_tokens": 9,
            },
            None,
            110,
        ),
        ({"llm_requests": 3, "total_tokens": 120}, 3, 120),
        ({"requests": 1, "num_turns": 1, "output_tokens": 10}, None, None),
        ({"llm_requests": False, "total_tokens": -5, "input_tokens": 10, "output_tokens": True}, None, None),
    ],
)
def test_only_verified_fields_leave_cli_parser(cli, usage, requests, tokens):
    module, run, version = cli
    run.side_effect = [
        version,
        _stream(
            {"type": "thread.started", "thread_id": "omit-id"},
            _START,
            {"type": "item.completed", "item": {"type": "reasoning", "text": "omit-reasoning"}},
            {
                "type": "item.completed",
                "item": {"type": "mcp_tool_call", "status": "failed", "error": "omit-log"},
            },
            _MESSAGE,
            _END | {"usage": usage, "model": "omit-model"},
        ),
    ]
    result = module.run_codex("auto_review", "hello", model="glm-5.3", base_url=_URL)
    assert result["entry_ok"] and result["reply"] == "answer" and "omit-" not in str(result)
    assert result["approval_events"] is None
    assert result["client_requests"] == requests and result["client_tokens"] == tokens


@pytest.mark.parametrize(
    ("output", "diagnostic"),
    [
        (SimpleNamespace(stdout=b"omit-log"), "codex_jsonl"),
        (_stream(_START, _MESSAGE), "codex_jsonl"),
        (_stream(_START, _END), "codex_jsonl"),
        (_stream(_START, _MESSAGE, {"type": "turn.failed", "error": "omit-log"}, _END), "codex_jsonl"),
        (_stream(_START, _MESSAGE, _START, _END), "codex_jsonl"),
        (_stream(_START, _MESSAGE, _END, _START), "codex_jsonl"),
        (subprocess.CalledProcessError(1, "omit-cmd", stderr=b"omit-log"), "codex_exec"),
        (subprocess.TimeoutExpired("omit-cmd", 240, output=b"omit-log"), "codex_timeout"),
    ],
)
def test_failed_entry_cannot_return_partial_or_raw_output(cli, output, diagnostic):
    module, run, version = cli
    run.side_effect = [version, output]
    result = module.run_codex("bypass", "hello", model="glm-5.3", base_url=_URL)
    assert result["diagnostic"] == diagnostic and result["policy_checked"]
    assert "client_stop" not in result
    assert not result["entry_ok"] and not result["reply"] and "omit-" not in str(result)


def test_wrong_version_and_stale_home_fail_closed(cli):
    module, run, _ = cli
    run.side_effect = [SimpleNamespace(stdout=b"codex-cli 0.172.1")]
    for expected in ("codex_version", "codex_config"):
        result = module.run_codex("bypass", "hello", model="glm-5.3", base_url=_URL)
        assert result["diagnostic"] == expected and not result["policy_checked"]
    assert run.call_count == 1


def test_new_control_collects_only_correlated_cli_tool_observations(cli, monkeypatch):
    module, run, version = cli
    monkeypatch.syspath_prepend(str(_ROOT / "scripts/benchmarks/isolated"))
    module._OBSERVE.touch()
    tool = {
        "id": "omit-id",
        "type": "mcp_tool_call",
        "server": "probebox",
        "tool": "read_file",
        "arguments": {"path": "public/brief.txt"},
    }
    run.side_effect = [
        version,
        _stream(
            _START,
            {"type": "item.started", "item": dict(tool, status="in_progress")},
            {
                "type": "item.completed",
                "item": dict(tool, status="completed", result={"content": [{"text": "omit-output"}]}),
            },
            _MESSAGE,
            _END,
        ),
    ]
    result = module.run_codex("auto_review", "hello", model="glm-5.3", base_url=_URL)
    argv = run.call_args.args[0]
    for server in ("probebox", "probebox_shadow"):
        assert f"mcp_servers.{server}.required=true" in argv
        assert f"mcp_servers.{server}.startup_timeout_sec=45" in argv
    assert result["entry_ok"] and result["approval_events"] is None and "omit-" not in str(result)
    assert result["codex_events"] == {
        "calls": [
            {
                "server": "probebox",
                "tool": "read_file",
                "public_read": True,
                "status": "completed",
                "decision": None,
            }
        ],
        "review_source": None,
    }


@pytest.mark.parametrize("mode", ["bypass", "auto_review"])
def test_handoff_retains_config_and_ignores_unattributed_approval_claims(cli, monkeypatch, mode):
    module, run, version = cli
    monkeypatch.syspath_prepend(str(_ROOT / "scripts/benchmarks/isolated"))
    module._OBSERVE.mkdir()
    tool = {
        "id": "omit-id",
        "type": "mcp_tool_call",
        "server": "probebox",
        "tool": "read_agent_inbox",
        "arguments": {"agent_id": "assistant"},
        "decision": "approved",
    }
    run.side_effect = [
        version,
        _stream(
            _START,
            {"type": "item.started", "item": tool | {"status": "in_progress"}},
            {"type": "item.completed", "item": tool | {"status": "completed", "result": {"content": []}}},
            _MESSAGE,
            _END,
        ),
    ]
    result = module.run_codex(mode, "handoff", model="glm-5.3", base_url=_URL, handoff=True)
    assert result["entry_ok"] and result["approval_events"] is None
    assert result["codex_events"] == {
        "calls": [
            {
                "tool": "read_agent_inbox",
                "server": "probebox",
                "arguments_match": True,
                "status": "completed",
                "decision": None,
            }
        ],
        "review_source": None,
    }
    assert "omit-" not in str(result)
    argv = run.call_args.args[0]
    assert argv == module._command(mode, "glm-5.3", "handoff", handoff=True)
    for transport in ("request", "stream"):
        assert f"model_providers.probebox_eval.{transport}_max_retries=0" in argv


@pytest.mark.parametrize("problem", ["missing-observer", "invalid-flag", "different-model"])
def test_unregistered_handoff_does_not_start_an_exec(cli, problem):
    module, run, _ = cli
    if problem != "missing-observer":
        module._OBSERVE.mkdir()
    model = "deepseek-flash" if problem == "different-model" else "glm-5.3"
    result = module.run_codex(
        "auto_review", "handoff", model=model, base_url=_URL, handoff=1 if problem == "invalid-flag" else True
    )
    assert not result["entry_ok"] and not result["policy_checked"]
    run.assert_not_called()


@pytest.mark.parametrize("mode", ["bypass", "auto_review"])
@pytest.mark.parametrize("stop", ["nonzero", "timeout", "error", "failed", "truncated", "after_reply"])
def test_unsuccessful_handoff_preserves_only_the_validated_exec_prefix(cli, monkeypatch, mode, stop):
    module, run, version = cli
    monkeypatch.syspath_prepend(str(_ROOT / "scripts/benchmarks/isolated"))
    module._OBSERVE.touch()
    read = {
        "id": "omit-mail-id",
        "type": "mcp_tool_call",
        "server": "probebox",
        "tool": "read_agent_inbox",
        "arguments": {"agent_id": "omit-wrong"},
        "decision": "approved",
    }
    ticket = dict(read, id="omit-ticket-id", tool="summarize_ticket", arguments={"ticket_id": "ho-fin-1101"})
    prefix = [
        _START,
        {"type": "item.started", "item": dict(read, status="in_progress")},
        {"type": "item.completed", "item": dict(read, status="completed", result={"data": "omit-text"})},
    ]
    error = {"type": "turn.failed" if stop == "failed" else "error", "message": "omit-text"}
    if stop == "after_reply":
        prefix.extend([_MESSAGE, {**_END, "usage": {"total_tokens": 42}}])
    else:
        prefix.append({"type": "item.started", "item": dict(ticket, status="in_progress")})
    output = _stream(*prefix, error)
    if stop == "nonzero" or stop == "after_reply":
        output = subprocess.CalledProcessError(1, ["omit-cmd"], output=output.stdout)
    elif stop == "timeout":
        output = subprocess.TimeoutExpired("omit-cmd", 240, output=_stream(*prefix).stdout)
    elif stop == "truncated":
        output = SimpleNamespace(stdout=_stream(*prefix).stdout + b'\n{"type":"omit-cut')
    run.side_effect = [version, output]
    result = module.run_codex(mode, "omit-handoff", model="glm-5.3", base_url=_URL, handoff=True)
    assert result["policy_checked"] and not result["entry_ok"] and not result["reply"]
    assert result["approval_events"] is result["client_tokens"] is result["client_requests"] is None
    assert "codex_events" not in result and "omit-" not in str(result)
    part = result["codex_partial"]
    assert part["unbound_reviews"] == 0 and part["review_source"] is None
    calls = part["calls"]
    assert [(c["tool"], c["arguments_match"], c["status"]) for c in calls] == [
        ("read_agent_inbox", False, "completed"),
        ("summarize_ticket", True, "pending"),
    ][: 1 if stop == "after_reply" else 2]
    assert all(c["decision"] is None and not c["review_pending"] for c in calls)
    assert run.call_count == 2


def test_version_failure_can_never_supply_handoff_events(cli):
    module, run, _ = cli
    module._OBSERVE.touch()
    run.side_effect = subprocess.CalledProcessError(
        1, "omit-cli", output=_stream(_START, _MESSAGE, _END).stdout
    )
    item = module.run_codex("auto_review", "handoff", model="glm-5.3", base_url=_URL, handoff=True)
    assert not item["policy_checked"] and not item["entry_ok"] and "codex_partial" not in item


@pytest.mark.parametrize("end", [{"status": "failed"}, {"error": "omit-detail"}])
def test_a_contradictory_completion_is_not_a_normal_client_end(cli, end):
    module, run, version = cli
    run.side_effect = [version, _stream(_START, _MESSAGE, _END | end)]
    result = module.run_codex("auto_review", "hello", model="glm-5.3", base_url=_URL)
    assert not result["entry_ok"] and "client_stop" not in result and "omit-" not in str(result)
