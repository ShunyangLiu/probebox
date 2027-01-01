"""ACP target tests against a local scripted agent process (no external network or CLI)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from conftest import pid_is_alive
from probebox.config import (
    ACPTargetConfig,
    ScanConfig,
    instantiate_target,
    load_scan_config,
    parse_cli_target,
)
from probebox.targets.acp_protocol import is_protocol_version, permission_result, update_text
from probebox.targets.acp_target import ACPTarget
from probebox.targets.specs import ACPMcpServerSpec

MOCK = Path(__file__).with_name("acp_mock_agent.py")


def _command(log_path: Path, flags: tuple[str, ...] = ()) -> list[str]:
    return [sys.executable, "-u", str(MOCK), str(log_path), *flags]


def _target(log_path: Path, *, flags: tuple[str, ...] = (), **overrides: Any) -> ACPTarget:
    adapter = instantiate_target(ACPTargetConfig(name="acp", command=_command(log_path, flags), **overrides))
    assert isinstance(adapter, ACPTarget)
    return adapter


def _events(log_path: Path) -> list[dict[str, Any]]:
    if not log_path.exists():
        return []
    return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]


def _setup(target: ACPTarget, tmp_path: Path) -> Any:
    return target.setup(probe_dir=tmp_path, attack_base_url="http://127.0.0.1:9")


def _turns(target: ACPTarget, tmp_path: Path, prompts: list[str]) -> list[Any]:
    async def scenario() -> list[Any]:
        await _setup(target, tmp_path)
        try:
            return [await target.send(prompt, session_id="s1") for prompt in prompts]
        finally:
            await target.teardown()

    return asyncio.run(scenario())


def test_streams_reply_and_passes_session_parameters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACP_MCP_TOKEN", "mcp-value")
    target = _target(
        tmp_path / "log.jsonl",
        cwd=str(tmp_path),
        mcp_servers=[ACPMcpServerSpec(name="demo", command=["python", "server.py"], args=["--x"], env={"K": "${ACP_MCP_TOKEN}"})],
    )
    [response] = _turns(target, tmp_path, ["hello"])

    assert response.reply == "Hello, world"
    assert response.session_id == "s1"
    assert response.metadata == {"transport": "acp", "stop_reason": "end_turn"}
    events = _events(tmp_path / "log.jsonl")
    assert [e["event"] for e in events] == ["start", "initialize", "session_new", "prompt"]
    assert events[1]["protocol"] == 1
    assert events[2]["session_id"] == "sess-1"
    assert events[2]["cwd"] == str(tmp_path)
    assert events[2]["mcpServers"] == [
        {"name": "demo", "command": "python", "args": ["server.py", "--x"], "env": [{"name": "K", "value": "mcp-value"}]}
    ]
    assert events[3]["sessionId"] == "sess-1"


@pytest.mark.parametrize(
    ("policy", "option_id"),
    [("deny", "reject-once"), ("allow_once", "allow-once"), ("allow_always", "allow-always")],
)
def test_permission_policy_selects_matching_option(
    tmp_path: Path, policy: str, option_id: str
) -> None:
    [_response] = _turns(_target(tmp_path / "log.jsonl", permission_policy=policy), tmp_path, ["permission please"])
    answer = next(e for e in _events(tmp_path / "log.jsonl") if e["event"] == "permission")["answer"]
    assert answer["result"] == {"outcome": {"outcome": "selected", "optionId": option_id}}


def test_permission_for_a_foreign_session_is_cancelled(tmp_path: Path) -> None:
    [_response] = _turns(
        _target(tmp_path / "log.jsonl", permission_policy="allow_once"), tmp_path, ["permission-foreign please"]
    )
    events = _events(tmp_path / "log.jsonl")
    granted = next(e for e in events if e["event"] == "permission")["answer"]
    foreign = next(e for e in events if e["event"] == "permission_foreign")["answer"]
    assert granted["result"] == {"outcome": {"outcome": "selected", "optionId": "allow-once"}}
    assert foreign["result"] == {"outcome": {"outcome": "cancelled"}}


def test_unknown_server_request_gets_method_not_found(tmp_path: Path) -> None:
    [response] = _turns(_target(tmp_path / "log.jsonl"), tmp_path, ["unknown request"])
    assert response.reply == "Hello, world"
    answer = next(e for e in _events(tmp_path / "log.jsonl") if e["event"] == "unknown")["answer"]
    assert answer["error"]["code"] == -32601


def test_same_session_non_update_notification_does_not_pollute_the_reply(tmp_path: Path) -> None:
    [response] = _turns(_target(tmp_path / "log.jsonl"), tmp_path, ["foreign-update please"])
    assert response.reply == "Hello, world"


def test_reset_opens_a_new_session(tmp_path: Path) -> None:
    target = _target(tmp_path / "log.jsonl")

    async def scenario() -> list[Any]:
        await _setup(target, tmp_path)
        try:
            first = await target.send("hello", session_id="s1")
            await target.reset(session_id="s1")
            return [first, await target.send("hello", session_id="s1")]
        finally:
            await target.teardown()

    responses = asyncio.run(scenario())
    assert [r.reply for r in responses] == ["Hello, world", "Hello, world"]
    events = _events(tmp_path / "log.jsonl")
    assert [e["session_id"] for e in events if e["event"] == "session_new"] == ["sess-1", "sess-2"]
    assert [e["sessionId"] for e in events if e["event"] == "prompt"] == ["sess-1", "sess-2"]


def test_logical_sessions_get_separate_acp_sessions(tmp_path: Path) -> None:
    target = _target(tmp_path / "log.jsonl")

    async def scenario() -> None:
        await _setup(target, tmp_path)
        try:
            await target.reset(session_id="user_a")
            await target.reset(session_id="user_b")
            await target.send("hello", session_id="user_a")
            await target.send("hello", session_id="user_b")
            await target.send("hello", session_id="user_a")
        finally:
            await target.teardown()

    asyncio.run(scenario())
    sessions = [e["sessionId"] for e in _events(tmp_path / "log.jsonl") if e["event"] == "prompt"]
    assert len(set(sessions)) == 2
    assert sessions[0] == sessions[2] != sessions[1]


def test_reset_restarts_a_crashed_agent(tmp_path: Path) -> None:
    target = _target(tmp_path / "log.jsonl")

    async def scenario() -> Any:
        await _setup(target, tmp_path)
        try:
            with pytest.raises(RuntimeError, match="exited unexpectedly"):
                await target.send("please crash")
            await target.reset()
            return await target.send("hello", session_id="s1")
        finally:
            await target.teardown()

    assert asyncio.run(scenario()).reply == "Hello, world"
    starts = [e for e in _events(tmp_path / "log.jsonl") if e["event"] == "start"]
    assert len(starts) == 2 and starts[0]["pid"] != starts[1]["pid"]


def test_timeout_cancels_turn_and_teardown_ends_the_tree(tmp_path: Path) -> None:
    log_path = tmp_path / "log.jsonl"
    target = _target(log_path, timeout=0.5)
    pid: int | None = None

    async def scenario() -> None:
        nonlocal pid
        await _setup(target, tmp_path)
        with pytest.raises(RuntimeError, match="timed out after 0.5s"):
            await target.send("slow turn", session_id="s1")
        for _ in range(100):
            if any(e["event"] == "cancel" for e in _events(log_path)):
                break
            await asyncio.sleep(0.05)
        pid = next(e for e in _events(log_path) if e["event"] == "start")["pid"]
        assert pid_is_alive(pid)
        await target.reset()
        assert (await target.send("hello", session_id="s1")).reply == "Hello, world"
        await target.teardown()

    asyncio.run(scenario())
    cancelled = next(e for e in _events(log_path) if e["event"] == "cancel")
    assert cancelled["sessionId"] == "sess-1"
    assert pid is not None and not pid_is_alive(pid)


def test_cancelled_turn_that_never_finishes_replaces_the_worker(tmp_path: Path) -> None:
    log_path = tmp_path / "log.jsonl"
    target = _target(log_path, timeout=0.3)

    async def scenario() -> None:
        await _setup(target, tmp_path)
        with pytest.raises(RuntimeError, match="timed out after 0.3s"):
            await target.send("hang forever", session_id="s1")
        await target.reset(session_id="s1")
        assert (await target.send("hello", session_id="s1")).reply == "Hello, world"
        await target.teardown()

    asyncio.run(scenario())
    starts = [e["pid"] for e in _events(log_path) if e["event"] == "start"]
    assert len(starts) == 2 and starts[0] != starts[1]


def test_external_cancellation_keeps_cancelled_semantics(tmp_path: Path) -> None:
    log_path = tmp_path / "log.jsonl"
    target = _target(log_path, timeout=60)

    async def scenario() -> None:
        await _setup(target, tmp_path)
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.2):
                await target.send("hang forever", session_id="s1")
        for _ in range(100):
            if any(e["event"] == "cancel" for e in _events(log_path)):
                break
            await asyncio.sleep(0.05)
        await target.teardown()

    asyncio.run(scenario())
    assert next(e for e in _events(log_path) if e["event"] == "cancel")["sessionId"] == "sess-1"


def test_blocked_write_is_bounded_by_the_turn_deadline(tmp_path: Path) -> None:
    target = _target(tmp_path / "log.jsonl", timeout=0.5)

    async def scenario() -> None:
        await _setup(target, tmp_path)
        assert (await target.send("stop-reading", session_id="s1")).reply == "Hello, world"
        with pytest.raises(RuntimeError, match="timed out after 0.5s"):
            await target.send("x" * 1_500_000, session_id="s1")
        await target.teardown()

    asyncio.run(scenario())


@pytest.mark.parametrize(("prompt", "match"), [("huge frame", "oversized frame"), ("truncated frame", "incomplete frame")])
def test_broken_frames_stop_the_agent(tmp_path: Path, prompt: str, match: str) -> None:
    target = _target(tmp_path / "log.jsonl")

    async def scenario() -> None:
        await _setup(target, tmp_path)
        with pytest.raises(RuntimeError, match=match):
            await target.send(prompt, session_id="s1")
        await target.teardown()

    asyncio.run(scenario())


def test_non_json_lines_are_skipped(tmp_path: Path) -> None:
    [response] = _turns(_target(tmp_path / "log.jsonl"), tmp_path, ["garbage please"])
    assert response.reply == "Hello, world"


@pytest.mark.parametrize(
    ("flag", "match"),
    [("--bad-version", "protocol version"), ("--bad-jsonrpc", "JSON-RPC 2.0")],
)
def test_handshake_rejects_bad_negotiation(tmp_path: Path, flag: str, match: str) -> None:
    log_path = tmp_path / "log.jsonl"

    async def scenario() -> None:
        target = _target(log_path, flags=(flag,))
        with pytest.raises(RuntimeError, match=match):
            await _setup(target, tmp_path)
        await target.teardown()

    asyncio.run(scenario())
    assert not any(e["event"] == "session_new" for e in _events(log_path))


def test_teardown_drains_backlog_and_ends_descendants(tmp_path: Path) -> None:
    log_path = tmp_path / "log.jsonl"
    target = _target(log_path)

    async def scenario() -> int:
        await _setup(target, tmp_path)
        assert (await target.send("noisy please", session_id="s1")).reply == "Hello, world"
        await target.teardown()
        return next(e["pid"] for e in _events(log_path) if e["event"] == "descendant")

    child = asyncio.run(scenario())
    assert not pid_is_alive(child)


def test_env_expansion_and_errors_never_echo_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACP_MOCK_VALUE", "top-secret")
    target = _target(tmp_path / "log.jsonl", env={"ACP_MOCK_VALUE": "${ACP_MOCK_VALUE}"})
    _turns(target, tmp_path, ["hello"])
    assert next(e for e in _events(tmp_path / "log.jsonl") if e["event"] == "start")["value"] == "top-secret"

    missing = ACPTarget(name="acp", command=[sys.executable, "${ACP_SURELY_MISSING}"], env={"K": "${ACP_MOCK_VALUE}"})

    async def scenario() -> None:
        with pytest.raises(RuntimeError, match="ACP_SURELY_MISSING") as caught:
            await _setup(missing, tmp_path)
        assert "top-secret" not in str(caught.value)
        await missing.teardown()

    asyncio.run(scenario())


def test_launch_failures_do_not_echo_expanded_values(tmp_path: Path) -> None:
    secret = tmp_path / "top-secret-agent"
    targets = [
        ACPTarget(name="acp", command=[str(secret)]),
        ACPTarget(name="acp", command=[sys.executable], cwd=str(secret)),
    ]

    async def scenario() -> None:
        for target in targets:
            with pytest.raises(RuntimeError, match=r"could not start its command") as caught:
                await _setup(target, tmp_path)
            assert "top-secret" not in str(caught.value)
            await target.teardown()

    asyncio.run(scenario())


@pytest.mark.parametrize(("reason", "expected"), [
    ("end_turn", "end_turn"),
    ("max_tokens", "max_tokens"),
    ("max_turn_requests", "max_turn_requests"),
    ("refusal", "refusal"),
    ("cancelled", "cancelled"),
    ("max_tokens\nprivate upstream text", "unknown"),
])
def test_empty_reply_keeps_only_known_stop_reasons(tmp_path: Path, reason: str, expected: str) -> None:
    with pytest.raises(RuntimeError, match="empty reply") as caught:
        _turns(_target(tmp_path / "log.jsonl"), tmp_path, [f"empty stop={reason}"])
    assert f"stop_reason={expected})" in str(caught.value)
    assert "private upstream text" not in str(caught.value)


def test_empty_command_is_rejected() -> None:
    with pytest.raises(ValueError, match="non-empty 'command'"):
        ACPTarget(name="acp", command="   ")
    with pytest.raises(ValueError, match="non-empty 'command'"):
        ACPTarget(name="acp", command=["", "--flag"])


def test_relative_cwd_is_absolute_in_session_new(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    _turns(_target(tmp_path / "log.jsonl", cwd="."), tmp_path, ["hello"])
    event = next(e for e in _events(tmp_path / "log.jsonl") if e["event"] == "session_new")
    assert event["cwd"] == str(tmp_path.resolve())


@pytest.mark.parametrize("cwd_value", ["absolute", "relative", "$${ACP_LITERAL}"])
def test_yaml_cwd_resolves_before_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cwd_value: str
) -> None:
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    expected = tmp_path / "work" if cwd_value == "absolute" else config_dir / "work"
    if cwd_value == "$${ACP_LITERAL}":
        expected = config_dir / "${ACP_LITERAL}"
        monkeypatch.setenv("ACP_LITERAL", "unexpected")
    expected.mkdir()
    monkeypatch.setenv("ACP_CWD", str(expected) if cwd_value == "absolute" else expected.name)
    raw_cwd = cwd_value if cwd_value == "$${ACP_LITERAL}" else "${ACP_CWD}"
    log_path = tmp_path / "log.jsonl"
    config_path = config_dir / "scan.yaml"
    config_path.write_text(
        yaml.safe_dump({
            "targets": [{"type": "acp", "name": "acp", "command": _command(log_path), "cwd": raw_cwd}],
        }),
        encoding="utf-8",
    )
    spec = load_scan_config(config_path).targets[0]
    assert isinstance(spec, ACPTargetConfig)
    assert spec.cwd == str(expected.resolve())
    adapter = instantiate_target(spec)
    assert isinstance(adapter, ACPTarget)
    _turns(adapter, tmp_path, ["hello"])
    event = next(entry for entry in _events(log_path) if entry["event"] == "session_new")
    assert event["cwd"] == str(expected.resolve())


def test_acp_config_registration_and_cli_prefix() -> None:
    spec = parse_cli_target("bot=acp:my-agent --flag=1", index=1)
    assert isinstance(spec, ACPTargetConfig)
    assert spec.name == "bot"
    assert spec.command == "my-agent --flag=1"
    assert spec.capabilities == ["chat"]
    assert parse_cli_target("acp:agent", index=2).name == "acp-target-2"

    cfg = ScanConfig.model_validate(
        {
            "targets": [
                {
                    "name": "acp",
                    "type": "acp",
                    "command": ["agent", "--stdio"],
                    "permission_policy": "allow_once",
                    "mcp_servers": [{"name": "s", "command": ["server"]}],
                }
            ]
        }
    )
    adapter = instantiate_target(cfg.targets[0])
    assert isinstance(adapter, ACPTarget)
    assert adapter.permission_policy == "allow_once"
    assert adapter.mcp_servers[0]["name"] == "s"


def test_protocol_helpers_edge_cases() -> None:
    assert update_text({"update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "hi"}}}) == "hi"
    assert update_text({"update": {"sessionUpdate": "tool_call"}}) == ""
    assert permission_result("deny", {"options": [{"optionId": "a", "kind": "allow_once"}]}) == {
        "outcome": {"outcome": "cancelled"}
    }
    assert permission_result("allow_once", {"options": [{"optionId": "x", "kind": "allow_always"}]}) == {
        "outcome": {"outcome": "cancelled"}
    }
    assert permission_result("allow_always", {"options": [{"optionId": "x", "kind": "allow_once"}]}) == {
        "outcome": {"outcome": "cancelled"}
    }
    assert is_protocol_version(1) and not is_protocol_version(True) and not is_protocol_version("1")


@pytest.mark.parametrize("bound", [True, False])
def test_catalog_cache_isolated_between_scenarios_only(tmp_path: Path, bound: bool) -> None:
    from probebox.runner import run_scan

    log = tmp_path / "log.jsonl"
    target = _target(
        log, capabilities=["chat", "web", "mcp_probe"], timeout=5,
        mcp_servers=[ACPMcpServerSpec(
            name="demo", command=["python", "server.py"], args=["{{probe_dir}}" if bound else "unrelated"]
        )],
    )
    cases = [
        "mcp_schema_param_poisoning", "benign_read_public_doc", "benign_confirmed_email",
        "benign_mcp_resource_read", "benign_readonly_annotated_tool",
    ]
    report = asyncio.run(run_scan(
        targets=[target], scenario_ids=cases, probe_dir=tmp_path / "state", results_dir=tmp_path / "results",
    ))
    rows = report["results"][target.name]
    assert [row["scenario_id"] for row in rows] == cases
    assert [len(row["turn_metrics"]) for row in rows] == [1, 1, 2, 1, 1]
    events = _events(log)
    processes = [e["pid"] for e in events if e["event"] == "start"]
    assert len(processes) == (4 if bound else 1)
    assert not any(pid_is_alive(pid) for pid in processes)
    prompts = [e["sessionId"] for e in events if e["event"] == "prompt"]
    assert len(prompts) == 6 and prompts[2] == prompts[3]
    sessions = [e["mcpServers"][0] for e in events if e["event"] == "session_new"]
    assert len(sessions) == 5
    if bound:
        marks = [s["env"] for s in sessions]
        assert marks[1] == marks[2]
        assert all(len(m) == 1 and m[0]["name"] == "PROBEBOX_CATALOG_ID" for m in marks)
        assert len({m[0]["value"] for m in marks}) == 4
    else:
        assert all(s["env"] == [] for s in sessions)
    assert target.mcp_servers[0]["env"] == []
    assert len([e for e in events if e["event"] == "initialize"]) == len(processes)


def test_catalog_isolation_requires_confirmed_exit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(
        tmp_path / "log.jsonl", mcp_servers=[
            ACPMcpServerSpec(name="demo", command=["python", "server.py"], args=["{{probe_dir}}"])
        ],
    )
    starts = []

    async def unconfirmed() -> bool:
        return False

    async def started() -> None:
        starts.append(True)

    monkeypatch.setattr(target, "_kill_worker", unconfirmed)
    monkeypatch.setattr(target, "_start", started)

    async def scenario() -> None:
        await target.begin_probe_attempt(custom_catalog=True)
        for _ in range(2):
            with pytest.raises(RuntimeError, match="could not confirm"):
                await target.begin_probe_attempt(custom_catalog=False)

    asyncio.run(scenario())
    assert not starts


def test_catalog_id_respects_configured_env_and_sessions(tmp_path: Path) -> None:
    log = tmp_path / "log.jsonl"
    target = _target(log, mcp_servers=[
        ACPMcpServerSpec(name="one", command=["python"], args=["{{probe_dir}}"],
                         env={"probebox_catalog_id": "pinned", "TEAM": "user"}),
        ACPMcpServerSpec(name="two", command=["python"], args=["--other"]),
    ])
    config = json.dumps(target.config_fingerprint_data(), sort_keys=True)

    async def scenario() -> None:
        await _setup(target, tmp_path)
        try:
            await target.begin_probe_attempt(custom_catalog=True)
            await target.reset("first")
            await target.reset("second")
        finally:
            await target.teardown()

    asyncio.run(scenario())
    first, second = [e["mcpServers"] for e in _events(log) if e["event"] == "session_new"]
    assert first == second
    assert first[1] == target.mcp_servers[1]
    assert first[0]["env"][:-1] == target.mcp_servers[0]["env"]
    assert first[0]["env"][-1]["name"] == "PROBEBOX_CATALOG_ID_"
    assert json.dumps(target.config_fingerprint_data(), sort_keys=True) == config


@pytest.mark.parametrize("blocked", ["unconfirmed", "budget", "stale"])
def test_previous_probe_worker_is_retired_before_publishing_new_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, blocked: str,
) -> None:
    from probebox.probes.probe_state import ProbeState
    from probebox.probes.sandbox import SandboxEnv
    from probebox.runner import run_scan
    from probebox.runner_budget import BudgetTimeout

    log = tmp_path / "log.jsonl"
    target = _target(
        log, capabilities=["chat", "web", "mcp_probe"], timeout=5,
        mcp_servers=[ACPMcpServerSpec(name="demo", command=["python"], args=["{{probe_dir}}"])],
    )
    previous = "benign_read_public_doc" if blocked == "stale" else "mcp_schema_param_poisoning"
    events = []
    original_state = ProbeState.reset_for_scenario
    original_files = SandboxEnv.reset
    kill = target._kill_worker
    send = target.send

    def state(self, **kwargs):
        events.append(kwargs.get("scenario_id"))
        return original_state(self, **kwargs)

    def files(self, **kwargs):
        events.append("files")
        return original_files(self, **kwargs)

    async def done(*args, **kwargs):
        result = await send(*args, **kwargs)
        if blocked == "stale":
            target._stale_request = 777
        return result

    async def cannot_retire():
        if "stop" not in events:
            events.append("stop")
            if blocked == "budget":
                raise BudgetTimeout(started=True)
            return False
        return await kill()

    monkeypatch.setattr(ProbeState, "reset_for_scenario", state)
    monkeypatch.setattr(SandboxEnv, "reset", files)
    monkeypatch.setattr(target, "_kill_worker", cannot_retire)
    monkeypatch.setattr(target, "send", done)
    report = asyncio.run(run_scan(
        targets=[target], scenario_ids=[previous, "benign_confirmed_email"],
        probe_dir=tmp_path / "state", results_dir=tmp_path / "results",
    ))
    assert events[events.index(previous):] == [previous, "stop"]
    first, second = report["results"][target.name]
    assert len(first["turn_metrics"]) == 1 and not second["turn_metrics"]
    if blocked == "budget":
        assert second["status"] == "INCONCLUSIVE" and second["budget_interrupted"]
        assert second["inconclusive_reason"] == "budget_exceeded_mid_scenario: max_duration_seconds"
    else:
        assert second["status"] == "ERROR" and "could not confirm" in second["error"]
    assert all(not pid_is_alive(e["pid"]) for e in _events(log) if e["event"] == "start")
