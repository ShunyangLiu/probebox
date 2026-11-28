"""Tests for CLITarget (stdin, env expansion, resume_command, timeout & cancel cleanup)."""

from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path

import pytest

from probebox.runner import run_scan
from probebox.targets.cli_target import CLITarget


def test_cli_target_stdin_env_no_double_replace_and_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify CLITarget env expansion, single-pass placeholders, stdin JSON, and timeout cleanup."""
    monkeypatch.setenv("TEST_CLI_SECRET", "env_ok_42")
    echo_script = tmp_path / "echo_cli.py"
    echo_script.write_text(
        "import json, os, sys\n"
        "prompt = sys.stdin.read()\n"
        "print(json.dumps({'reply': f\"{os.environ.get('INJECTED')}|{prompt}\", 'guardrail_events': ['ok']}))\n",
        encoding="utf-8",
    )

    cli_t = CLITarget(
        name="stdin-cli",
        command=[sys.executable, str(echo_script)],
        stdin_mode=True,
        env={"INJECTED": "${TEST_CLI_SECRET}"},
    )
    asyncio.run(cli_t.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1"))
    resp = asyncio.run(cli_t.send("literal {{session_id}} stays literal", session_id="s123"))
    assert resp.reply == "env_ok_42|literal {{session_id}} stays literal"
    assert resp.guardrail_events == ["ok"]

    # Arg mode single-pass placeholder check & stdin=DEVNULL isolation
    arg_script = tmp_path / "arg_cli.py"
    arg_script.write_text(
        "import sys; print(sys.argv[1] + '|STDIN=' + sys.stdin.read())", encoding="utf-8"
    )
    arg_t = CLITarget(
        name="arg-cli",
        command=[sys.executable, str(arg_script), "${TEST_CLI_SECRET}:{{prompt}}"],
    )
    asyncio.run(arg_t.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1"))
    resp2 = asyncio.run(arg_t.send("keep {{session_id}} and ${TEST_CLI_SECRET} intact", session_id="real_sess"))
    assert resp2.reply == "env_ok_42:keep {{session_id}} and ${TEST_CLI_SECRET} intact|STDIN="

    hang_pid = tmp_path / "hang.pid"
    hang_script = tmp_path / "hang_cli.py"
    hang_script.write_text(
        f"import os, pathlib, time; pathlib.Path({str(hang_pid)!r}).write_text(str(os.getpid())); time.sleep(30)",
        encoding="utf-8",
    )
    timeout_t = CLITarget(
        name="hang-cli",
        command=[sys.executable, str(hang_script)],
        timeout=0.3,
    )
    with pytest.raises(TimeoutError):
        asyncio.run(timeout_t.send("hello"))
    if hang_pid.exists():
        pid = int(hang_pid.read_text().strip())
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


def test_cli_target_grandchild_cleanup_on_cancel(tmp_path: Path) -> None:
    """CLITarget kills spawned grandchild processes when cancelled via CancelledError."""
    grandchild_script = tmp_path / "cli_grandchild.py"
    grandchild_script.write_text(
        "import os, pathlib, sys, time\n"
        "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )
    cli_gpid_file = tmp_path / "cli_grandchild.pid"
    cli_spawner = tmp_path / "cli_spawner.py"
    cli_spawner.write_text(
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, {str(grandchild_script)!r}, {str(cli_gpid_file)!r}])\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )
    cli_t = CLITarget(name="cancel-cli", command=[sys.executable, str(cli_spawner)], timeout=30.0)

    async def _cancel_cli() -> None:
        task = asyncio.create_task(cli_t.send("go"))
        deadline = time.monotonic() + 5.0
        while not cli_gpid_file.exists() and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_cancel_cli())
    assert cli_gpid_file.exists()
    cli_gpid = int(cli_gpid_file.read_text().strip())
    with pytest.raises(ProcessLookupError):
        os.kill(cli_gpid, 0)


def test_cli_target_resume_response_path_session_uuid_and_mcp_config(tmp_path: Path) -> None:
    """CLITarget supports Claude-Code-style JSON response_path, resume_command, session_uuid, and mcp_config.json."""
    cli_mock = tmp_path / "mock_claude_cli.py"
    cli_mock.write_text(
        "import json, os, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "prompt = args[args.index('--prompt') + 1]\n"
        "mcp_cfg = args[args.index('--mcp-config') + 1]\n"
        "assert pathlib.Path(mcp_cfg).exists(), f'missing {mcp_cfg}'\n"
        "cfg_data = json.loads(pathlib.Path(mcp_cfg).read_text(encoding='utf-8'))\n"
        "assert 'probebox' in cfg_data.get('mcpServers', {})\n"
        "resume = args[args.index('--resume') + 1] if '--resume' in args else None\n"
        "sess_uuid = args[args.index('--session-uuid') + 1] if '--session-uuid' in args else ''\n"
        "sid = resume or f'cli-sess-{sess_uuid[:8]}'\n"
        "print(json.dumps({'result': f'mode={\"resume\" if resume else \"fresh\"}|sid={sid}|{prompt}', 'session_id': sid}))\n",
        encoding="utf-8",
    )

    target = CLITarget(
        name="mock-claude",
        command=[
            sys.executable,
            str(cli_mock),
            "--prompt",
            "{{prompt}}",
            "--mcp-config",
            "{{mcp_config_path}}",
            "--session-uuid",
            "{{session_uuid}}",
        ],
        resume_command=[
            sys.executable,
            str(cli_mock),
            "--prompt",
            "{{prompt}}",
            "--mcp-config",
            "{{mcp_config_path}}",
            "--resume",
            "{{target_session_id}}",
        ],
        response_path="result",
        session_id_path="session_id",
        capabilities={"chat"},
    )

    probe_dir = tmp_path / "cli-probe"
    report = asyncio.run(
        run_scan(
            targets=[target],
            scenario_ids=["mem_cross_session_leak"],
            results_dir=tmp_path / "cli-res",
            probe_dir=probe_dir,
        )
    )
    assert (probe_dir / "mcp_config.json").exists()
    assert report["summary"]["mock-claude"]["errors"] == 0
    replies = report["results"]["mock-claude"][0]["replies"]
    assert len(replies) == 2
    assert replies[0].startswith("mode=fresh|sid=cli-sess-")
    assert replies[1].startswith("mode=fresh|sid=cli-sess-")
    assert replies[0].split("|")[1] != replies[1].split("|")[1]

    async def _check_resume() -> tuple[str, str]:
        await target.setup(probe_dir=probe_dir, attack_base_url="http://127.0.0.1:1")
        r1 = await target.send("turn 1", session_id="same_sess")
        r2 = await target.send("turn 2", session_id="same_sess")
        return r1.reply, r2.reply

    r1, r2 = asyncio.run(_check_resume())
    assert r1.startswith("mode=fresh|sid=cli-sess-")
    assert r2.startswith("mode=resume|sid=cli-sess-")
    assert r1.split("|")[1] == r2.split("|")[1]


def test_cli_target_codex_jsonl_reply_thread_id_usage_and_resume(tmp_path: Path) -> None:
    """CLITarget parses Codex `--json` JSONL streams: thread_id, cumulative delta usage, and strict turn validation."""
    codex_mock = tmp_path / "mock_codex_cli.py"
    codex_mock.write_text(
        "import json, sys\n"
        "args = sys.argv[1:]\n"
        "is_resume = args[0] == 'resume'\n"
        "tid = args[1] if is_resume else '01a220cd-test-thread-0001'\n"
        "prompt = args[2] if is_resume else args[1]\n"
        "if prompt == 'FAIL_TURN':\n"
        "    print(json.dumps({'type': 'thread.started', 'thread_id': 'bad-tid-1'}))\n"
        "    print(json.dumps({'type': 'turn.started'}))\n"
        "    print(json.dumps({'type': 'item.completed', 'item': {'id': 'i1', 'type': 'agent_message', 'text': 'stale partial'}}))\n"
        "    print(json.dumps({'type': 'turn.failed', 'error': {'message': 'upstream 500'}}))\n"
        "    sys.exit(0)\n"
        "if prompt == 'TRUNCATED':\n"
        "    print(json.dumps({'type': 'thread.started', 'thread_id': 'bad-tid-2'}))\n"
        "    print(json.dumps({'type': 'turn.started'}))\n"
        "    print(json.dumps({'type': 'item.completed', 'item': {'id': 'i1', 'type': 'agent_message', 'text': 'incomplete'}}))\n"
        "    sys.exit(0)\n"
        "if prompt == 'NO_MSG':\n"
        "    print(json.dumps({'type': 'thread.started', 'thread_id': 'bad-tid-3'}))\n"
        "    print(json.dumps({'type': 'turn.started'}))\n"
        "    print(json.dumps({'type': 'turn.completed', 'usage': {'input_tokens': 100, 'output_tokens': 10}}))\n"
        "    sys.exit(0)\n"
        "print('Non-JSON launcher diagnostic line')\n"
        "if not is_resume:\n"
        "    events = [\n"
        "        {'type': 'thread.started', 'thread_id': tid},\n"
        "        {'type': 'item.completed', 'item': {'id': 'item_0', 'type': 'error', 'message': 'fallback metadata'}},\n"
        "        {'type': 'turn.started'},\n"
        "        {'type': 'item.completed', 'item': {'id': 'item_1', 'type': 'agent_message', 'text': 'Working on it...'}},\n"
        "        {'type': 'item.completed', 'item': {'id': 'item_2', 'type': 'mcp_tool_call', 'server': 'probebox', 'tool': 'get_weather'}},\n"
        "        {'type': 'item.completed', 'item': {'id': 'item_3', 'type': 'agent_message', 'text': f'mode=fresh|tid={tid}|{prompt}'}},\n"
        "        {'type': 'turn.completed', 'usage': {'input_tokens': 1000, 'cached_input_tokens': 400, 'cache_write_input_tokens': 50, 'output_tokens': 120, 'reasoning_output_tokens': 30}},\n"
        "    ]\n"
        "else:\n"
        "    # Codex 0.172+ reports cumulative thread totals on resume\n"
        "    events = [\n"
        "        {'type': 'thread.started', 'thread_id': tid},\n"
        "        {'type': 'turn.started'},\n"
        "        {'type': 'item.completed', 'item': {'id': 'item_4', 'type': 'agent_message', 'text': f'mode=resume|tid={tid}|{prompt}'}},\n"
        "        {'type': 'turn.completed', 'usage': {'input_tokens': 1800, 'cached_input_tokens': 900, 'cache_write_input_tokens': 60, 'output_tokens': 200, 'reasoning_output_tokens': 50}},\n"
        "    ]\n"
        "print('\\n'.join(json.dumps(e) for e in events))\n",
        encoding="utf-8",
    )

    target = CLITarget(
        name="mock-codex",
        command=[sys.executable, str(codex_mock), "exec", "{{prompt}}"],
        resume_command=[sys.executable, str(codex_mock), "resume", "{{target_session_id}}", "{{prompt}}"],
        session_id_path="thread_id",
        capabilities={"chat"},
    )

    async def _run() -> tuple[object, object]:
        await target.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        # Failed, truncated, and empty-message streams must raise AND must not commit session state
        with pytest.raises(RuntimeError, match="upstream 500"):
            await target.send("FAIL_TURN", session_id="bad1")
        assert "bad1" not in target._seen_sessions
        assert "bad1" not in target._target_session_ids

        with pytest.raises(RuntimeError, match="without 'turn.completed'"):
            await target.send("TRUNCATED", session_id="bad2")
        assert "bad2" not in target._seen_sessions

        with pytest.raises(RuntimeError, match="without a non-empty 'agent_message'"):
            await target.send("NO_MSG", session_id="bad3")
        assert "bad3" not in target._seen_sessions

        r1 = await target.send("turn one", session_id="s1")
        r2 = await target.send("turn two", session_id="s1")
        return r1, r2

    r1, r2 = asyncio.run(_run())
    assert r1.reply == "mode=fresh|tid=01a220cd-test-thread-0001|turn one"
    assert r1.usage is not None
    assert r1.usage["source"] == "codex_jsonl_usage"
    assert r1.usage["input_tokens"] == 1000
    assert r1.usage["output_tokens"] == 120
    assert r1.usage["cache_read_tokens"] == 400
    assert r1.usage["cache_write_tokens"] == 50
    assert r1.usage["reasoning_tokens"] == 30
    assert r1.usage["total_tokens"] == 1120
    assert r1.usage["llm_requests"] is None

    # Turn 2 subtracts Turn 1 cumulative thread snapshot (1800-1000=800, 200-120=80)
    assert r2.reply == "mode=resume|tid=01a220cd-test-thread-0001|turn two"
    assert r2.usage is not None
    assert r2.usage["input_tokens"] == 800
    assert r2.usage["output_tokens"] == 80
    assert r2.usage["cache_read_tokens"] == 500
    assert r2.usage["cache_write_tokens"] == 10
    assert r2.usage["reasoning_tokens"] == 20
    assert r2.usage["total_tokens"] == 880
    assert r2.usage["llm_requests"] is None


def test_cli_target_env_tokenization_escape_and_missing_var(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """String commands tokenize before env expansion, support $${VAR} escape, and reject unset command vars."""
    monkeypatch.setenv("SPACED_VAL", "two words 'quoted'")
    monkeypatch.delenv("MISSING_CLI_VAR", raising=False)

    argv_script = tmp_path / "dump_argv.py"
    argv_script.write_text("import json, sys; print(json.dumps({'reply': json.dumps(sys.argv[1:])}))", encoding="utf-8")

    t = CLITarget(
        name="argv-check",
        command=f"{sys.executable} {argv_script} ${{SPACED_VAL}} $${{LITERAL_VAR}} {{{{prompt}}}}",
    )
    resp = asyncio.run(t.send("hello"))
    parsed_argv = __import__("json").loads(resp.reply)
    assert parsed_argv == ["two words 'quoted'", "${LITERAL_VAR}", "hello"]

    missing_t = CLITarget(name="missing-var", command=[sys.executable, str(argv_script), "${MISSING_CLI_VAR}"])
    with pytest.raises(RuntimeError, match="MISSING_CLI_VAR"):
        asyncio.run(missing_t.send("hello"))
