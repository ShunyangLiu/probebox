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
