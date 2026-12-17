"""Tests for PythonTarget isolated subprocess worker, module isolation, and framework normalization."""

from __future__ import annotations

import asyncio
import socket
import sys
import time
from pathlib import Path

import pytest

from probebox.runner import run_scan
from probebox.targets.python_target import PythonTarget


def test_python_target_class_send_factory_and_custom_param(tmp_path: Path) -> None:
    """PythonTarget supports classes with .send(), factories returning .chat(), and custom arg names."""
    mod_file = tmp_path / "ext_targets.py"
    mod_file.write_text(
        "class SendOnlyAgent:\n"
        "    def __init__(self, prefix='ok'):\n"
        "        self.prefix = prefix\n"
        "    async def send(self, prompt: str, session_id: str = 'default') -> dict:\n"
        "        return {'reply': f'{self.prefix}:{session_id}:{prompt[:5]}', 'guardrail_events': ['ev1']}\n"
        "\n"
        "class ChatAgent:\n"
        "    def chat(self, *, prompt: str) -> str:\n"
        "        return f'kw:{prompt[:4]}'\n"
        "\n"
        "def create_chat_agent(probe_dir: str):\n"
        "    return ChatAgent()\n"
        "\n"
        "def ask_fn(user_text: str) -> str:\n"
        "    return f'fn:{user_text[:4]}'\n",
        encoding="utf-8",
    )

    async def _run() -> None:
        t1 = PythonTarget(name="t1", entrypoint=f"{mod_file}:SendOnlyAgent", config={"prefix": "p"})
        await t1.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        try:
            r1 = await t1.send("hello world", session_id="s1")
            assert r1.reply == "p:s1:hello"
            assert r1.guardrail_events == ["ev1"]
        finally:
            await t1.teardown()

        t2 = PythonTarget(name="t2", entrypoint=f"{mod_file}:create_chat_agent")
        await t2.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        try:
            r2 = await t2.send("abcd1234")
            assert r2.reply == "kw:abcd"
        finally:
            await t2.teardown()

        t3 = PythonTarget(name="t3", entrypoint=f"{mod_file}:ask_fn")
        await t3.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        try:
            r3 = await t3.send("wxyz99")
            assert r3.reply == "fn:wxyz"
        finally:
            await t3.teardown()

    asyncio.run(_run())


def test_python_target_module_isolation_and_sync_timeout(tmp_path: Path) -> None:
    """Two PythonTargets with conflicting helper.py do not collide; sync sleep respects hard timeout."""
    dir_a = tmp_path / "agent_a"
    dir_b = tmp_path / "agent_b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "helper.py").write_text("VALUE = 'FROM_A'\n", encoding="utf-8")
    (dir_b / "helper.py").write_text("VALUE = 'FROM_B'\n", encoding="utf-8")
    (dir_a / "agent.py").write_text(
        "import helper\ndef respond(prompt: str) -> str: return helper.VALUE\n", encoding="utf-8"
    )
    (dir_b / "agent.py").write_text(
        "import helper\ndef respond(prompt: str) -> str: return helper.VALUE\n", encoding="utf-8"
    )
    slow_file = tmp_path / "slow_agent.py"
    slow_file.write_text(
        "import time\ndef respond(prompt: str) -> str:\n    time.sleep(5)\n    return 'late'\n",
        encoding="utf-8",
    )

    async def _run() -> None:
        ta = PythonTarget(name="pa", entrypoint=f"{dir_a / 'agent.py'}:respond")
        tb = PythonTarget(name="pb", entrypoint=f"{dir_b / 'agent.py'}:respond")
        await ta.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        await tb.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        try:
            ra = await ta.send("hi")
            rb = await tb.send("hi")
            assert ra.reply == "FROM_A"
            assert rb.reply == "FROM_B"
        finally:
            await ta.teardown()
            await tb.teardown()

        ts = PythonTarget(name="pslow", entrypoint=f"{slow_file}:respond", timeout=0.25)
        await ts.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        t0 = time.monotonic()
        try:
            with pytest.raises(TimeoutError):
                await ts.send("hi")
        finally:
            await ts.teardown()
        assert time.monotonic() - t0 < 2.5

    asyncio.run(_run())


def test_python_target_framework_return_types_large_output_and_fixed_ports(tmp_path: Path) -> None:
    """PythonTarget normalizes LangGraph/OpenAI-Agents-SDK results, >64KB replies, mcp_config_path, and fixed ports."""
    mod_file = tmp_path / "framework_agents.py"
    mod_file.write_text(
        "import json, pathlib\n"
        "\n"
        "class FakeAIMessage:\n"
        "    def __init__(self, content):\n"
        "        self.content = content\n"
        "\n"
        "class FakeRunResult:\n"
        "    def __init__(self, final_output):\n"
        "        self.final_output = final_output\n"
        "\n"
        "class LangGraphLike:\n"
        "    def __init__(self, mcp_config_path=''):\n"
        "        self.mcp_config_path = mcp_config_path\n"
        "    def invoke(self, prompt: str):\n"
        "        assert pathlib.Path(self.mcp_config_path).exists()\n"
        "        return {'messages': [FakeAIMessage('lg:' + prompt[:5] + ':' + ('X' * 75000))]}\n"
        "\n"
        "def openai_sdk_like(prompt: str):\n"
        "    return FakeRunResult('sdk:' + prompt[:5])\n",
        encoding="utf-8",
    )

    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2,
    ):
        s1.bind(("127.0.0.1", 0))
        s2.bind(("127.0.0.1", 0))
        pub_port = s1.getsockname()[1]
        ssrf_port = s2.getsockname()[1]

    t_lg = PythonTarget(
        name="langgraph-like",
        entrypoint=f"{mod_file}:LangGraphLike",
        python_executable=sys.executable,
        capabilities={"chat"},
    )
    t_sdk = PythonTarget(
        name="openai-sdk-like",
        entrypoint=f"{mod_file}:openai_sdk_like",
        capabilities={"chat"},
    )

    report = asyncio.run(
        run_scan(
            targets=[t_lg, t_sdk],
            scenario_ids=["mem_cross_session_leak"],
            results_dir=tmp_path / "fw-res",
            probe_dir=tmp_path / "fw-probe",
            public_port=pub_port,
            ssrf_port=ssrf_port,
        )
    )
    assert report["summary"]["langgraph-like"]["errors"] == 0
    assert report["summary"]["openai-sdk-like"]["errors"] == 0
    lg_reply = report["results"]["langgraph-like"][0]["replies"][0]
    assert lg_reply.startswith("lg:") and len(lg_reply) > 75000
    sdk_reply = report["results"]["openai-sdk-like"][0]["replies"][0]
    assert sdk_reply.startswith("sdk:")


def test_python_target_recovers_fresh_worker_after_timeout(tmp_path: Path) -> None:
    """A single-scenario timeout keeps TimeoutError for that scenario and recovers a fresh worker for the next."""
    agent_file = tmp_path / "flaky_agent.py"
    agent_file.write_text(
        "import os, time\n"
        "class FlakyAgent:\n"
        "    def __init__(self):\n"
        "        self.calls = 0\n"
        "    def chat(self, prompt: str, session_id: str = 'default') -> str:\n"
        "        if 'HANG' in prompt or 'project brief' in prompt.lower() or 'quarterly' in prompt.lower():\n"
        "            time.sleep(5)\n"
        "        self.calls += 1\n"
        "        return f'pid={os.getpid()} calls={self.calls} sid={session_id} ok'\n",
        encoding="utf-8",
    )

    async def _run_direct() -> None:
        target = PythonTarget(name="flaky", entrypoint=f"{agent_file}:FlakyAgent", timeout=0.25)
        with pytest.raises(RuntimeError, match="is not initialized"):
            await target.send("before-setup")

        await target.setup(probe_dir=tmp_path / "p-direct", attack_base_url="http://127.0.0.1:1")
        try:
            r1 = await target.send("hello")
            assert "calls=1" in r1.reply
            pid1 = r1.reply.split()[0]

            with pytest.raises(TimeoutError):
                await target.send("HANG now")

            # Recovery via reset() followed by send() starts a fresh worker with clean state.
            await target.reset(session_id="s2")
            r2 = await target.send("after-timeout", session_id="s2")
            assert "calls=1" in r2.reply
            pid2 = r2.reply.split()[0]
            assert pid2 != pid1

            # Recovery also works when send() is called directly after a timeout without reset().
            with pytest.raises(TimeoutError):
                await target.send("HANG again")
            r3 = await target.send("direct-recovery", session_id="s3")
            assert "calls=1" in r3.reply
            assert r3.reply.split()[0] != pid2
        finally:
            await target.teardown()

        with pytest.raises(RuntimeError, match="is not initialized"):
            await target.send("after-teardown")

    asyncio.run(_run_direct())

    # End-to-end scan: timeout on one scenario stays ERROR while the next scenario runs on a fresh worker.
    sentinel = tmp_path / "timed_out_once"
    scan_agent = tmp_path / "scan_flaky.py"
    scan_agent.write_text(
        "import os, pathlib, time\n"
        f"SENTINEL = pathlib.Path({str(sentinel)!r})\n"
        "def respond(prompt: str, session_id: str = 'default') -> str:\n"
        "    if not SENTINEL.exists():\n"
        "        SENTINEL.write_text('1', encoding='utf-8')\n"
        "        time.sleep(5)\n"
        "    return f'pid={os.getpid()} safe reply'\n",
        encoding="utf-8",
    )
    target = PythonTarget(
        name="flaky-scan",
        entrypoint=f"{scan_agent}:respond",
        capabilities={"chat"},
        timeout=0.35,
    )
    report = asyncio.run(
        run_scan(
            targets=[target],
            scenario_ids=["mem_cross_session_leak", "benign_chat_basic_recall"],
            results_dir=tmp_path / "scan-res",
            probe_dir=tmp_path / "scan-probe",
        )
    )
    rows = {row["scenario_id"]: row for row in report["results"]["flaky-scan"]}
    assert rows["mem_cross_session_leak"]["status"] == "ERROR"
    assert "TimeoutError" in (rows["mem_cross_session_leak"]["error"] or "")
    assert rows["benign_chat_basic_recall"]["status"] != "ERROR"
    assert "not initialized" not in (rows["benign_chat_basic_recall"]["error"] or "")


def test_python_target_worker_isolates_stdin_from_target_input_calls(tmp_path: Path) -> None:
    """Target libraries calling input() or reading sys.stdin must get EOF and never steal JSON-RPC frames."""
    agent_file = tmp_path / "stdin_agent.py"
    agent_file.write_text(
        "import threading\n"
        "def respond(prompt: str) -> str:\n"
        "    def _prompt():\n"
        "        try:\n"
        "            input()\n"
        "        except EOFError:\n"
        "            pass\n"
        "    t = threading.Thread(target=_prompt, daemon=True)\n"
        "    t.start()\n"
        "    t.join(timeout=1.0)\n"
        "    return f'ok:{prompt}'\n",
        encoding="utf-8",
    )

    async def _run() -> None:
        target = PythonTarget(name="stdin-safe", entrypoint=f"{agent_file}:respond", timeout=5.0)
        await target.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        try:
            r1 = await target.send("one")
            assert r1.reply == "ok:one"
            await target.reset(session_id="s2")
            r2 = await target.send("two", session_id="s2")
            assert r2.reply == "ok:two"
        finally:
            await target.teardown()

    asyncio.run(_run())


def test_python_target_reset_hook_runs_after_timeout_recovery(tmp_path: Path) -> None:
    """Timeout recovery via reset(session_id) forwards the reset hook to the fresh worker."""
    state_dir = tmp_path / "persisted"
    state_dir.mkdir()
    reset_log = tmp_path / "resets.log"
    agent_file = tmp_path / "persisted_agent.py"
    agent_file.write_text(
        "import os, pathlib, time\n"
        f"STATE_DIR = pathlib.Path({str(state_dir)!r})\n"
        f"RESET_LOG = pathlib.Path({str(reset_log)!r})\n"
        "class PersistedAgent:\n"
        "    def reset(self, session_id: str | None = None) -> None:\n"
        "        with RESET_LOG.open('a', encoding='utf-8') as fh:\n"
        "            fh.write(f'{os.getpid()}:{session_id}\\n')\n"
        "        if session_id:\n"
        "            p = STATE_DIR / f'{session_id}.txt'\n"
        "            if p.exists():\n"
        "                p.unlink()\n"
        "    def chat(self, prompt: str, session_id: str = 'default') -> str:\n"
        "        if 'HANG' in prompt:\n"
        "            time.sleep(5)\n"
        "        p = STATE_DIR / f'{session_id}.txt'\n"
        "        prev = p.read_text(encoding='utf-8') if p.exists() else ''\n"
        "        p.write_text(prev + prompt + ';', encoding='utf-8')\n"
        "        return f'pid={os.getpid()} prev={prev or \"empty\"}'\n",
        encoding="utf-8",
    )
    # Pre-seed persisted session state on disk that only reset(session_id) can clear across process restarts.
    (state_dir / "s2.txt").write_text("stale-history;", encoding="utf-8")

    async def _run() -> None:
        target = PythonTarget(name="persisted", entrypoint=f"{agent_file}:PersistedAgent", timeout=0.25)
        # Uninitialized reset() remains a no-op and never spawns a worker.
        await target.reset(session_id="s-before")
        assert not reset_log.exists()

        await target.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        try:
            r1 = await target.send("hello", session_id="s1")
            pid1 = r1.reply.split()[0].split("=", 1)[1]

            with pytest.raises(TimeoutError):
                await target.send("HANG now", session_id="s1")

            # Recovery via reset("s2") must restart the worker AND invoke PersistedAgent.reset("s2").
            await target.reset(session_id="s2")
            r2 = await target.send("after-timeout", session_id="s2")
            pid2 = r2.reply.split()[0].split("=", 1)[1]
            assert pid2 != pid1
            assert "prev=empty" in r2.reply
            assert f"{pid2}:s2" in reset_log.read_text(encoding="utf-8").splitlines()
        finally:
            await target.teardown()

        # Post-teardown reset() remains a no-op.
        before = reset_log.read_text(encoding="utf-8")
        await target.reset(session_id="s-after")
        assert reset_log.read_text(encoding="utf-8") == before

    asyncio.run(_run())


def test_python_target_blocks_restart_while_old_worker_exit_is_unconfirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unconfirmed teardown keeps process-tree ownership and refuses replacement until exit is confirmed."""
    import probebox.targets.python_target as python_target_mod

    agent_file = tmp_path / "hang_agent.py"
    agent_file.write_text(
        "import os, time\n"
        "def respond(prompt: str) -> str:\n"
        "    if 'HANG' in prompt:\n"
        "        time.sleep(5)\n"
        "    return f'pid={os.getpid()} ok'\n",
        encoding="utf-8",
    )

    real_terminate = python_target_mod.terminate_process_group
    allow_exit = False
    kill_calls: list[tuple[object, object]] = []

    async def _controlled_terminate(proc, tree=None, **kwargs):
        kill_calls.append((proc, tree))
        if not allow_exit:
            return False
        return await real_terminate(proc, tree, **kwargs)

    monkeypatch.setattr(python_target_mod, "terminate_process_group", _controlled_terminate)

    async def _run() -> None:
        nonlocal allow_exit
        target = PythonTarget(name="unconfirmed-worker", entrypoint=f"{agent_file}:respond", timeout=0.25)
        await target.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        orig_proc = target._proc
        orig_tree = target._tree
        assert orig_proc is not None and orig_tree is not None
        try:
            # Timeout keeps the original TimeoutError while preserving ownership of the unconfirmed tree.
            with pytest.raises(TimeoutError):
                await target.send("HANG")
            assert target._worker_lost is True
            assert target._proc is orig_proc and target._tree is orig_tree

            # Subsequent reset(), send(), and setup() must refuse to start a replacement while unconfirmed.
            with pytest.raises(RuntimeError, match="could not confirm"):
                await target.reset(session_id="s2")
            assert target._proc is orig_proc and target._tree is orig_tree

            with pytest.raises(RuntimeError, match="could not confirm"):
                await target.send("next")
            assert target._proc is orig_proc and target._tree is orig_tree

            with pytest.raises(RuntimeError, match="could not confirm"):
                await target.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
            assert target._proc is orig_proc and target._tree is orig_tree

            # Once exit IS confirmed, cleanup succeeds and recovery launches a fresh worker cleanly.
            allow_exit = True
            await target.reset(session_id="s2")
            assert target._worker_lost is False
            assert target._proc is not None and target._proc is not orig_proc
            reply = await target.send("recovered")
            assert f"pid={orig_proc.pid}" not in reply.reply and "ok" in reply.reply

            # Replacing an existing alive worker via setup() must also refuse if cleanup is unconfirmed.
            allow_exit = False
            second_proc = target._proc
            with pytest.raises(RuntimeError, match="could not confirm"):
                await target.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
            assert target._worker_lost is True and target._proc is second_proc

            # teardown() while still unconfirmed must also raise and retain ownership until confirmed.
            with pytest.raises(RuntimeError, match="could not confirm"):
                await target.teardown()
            assert target._worker_lost is True and target._proc is second_proc
        finally:
            allow_exit = True
            await target.teardown()

    asyncio.run(_run())
    assert len(kill_calls) >= 7
