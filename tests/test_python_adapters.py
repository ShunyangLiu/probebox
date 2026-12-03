"""Offline unit and real-subprocess tests for `probebox.adapters`."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from probebox.adapters._base import (
    OPENAI_DEFAULT_BASE_URL,
    load_mcp_config,
    resolve_llm_credentials,
)
from probebox.probes.probe_state import MCP_CONFIG_FILENAME
from probebox.targets.python_target import PythonTarget

SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")


def _write_pkg(root: Path, rel_path: str, content: str) -> None:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _write_mcp_config(probe_dir: Path) -> Path:
    cfg_path = probe_dir / MCP_CONFIG_FILENAME
    cfg_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "probebox": {
                        "command": sys.executable,
                        "args": ["-c", "pass"],
                        "env": {"STUB_MCP": "1"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    return cfg_path


def _worker_env(stub_dir: Path, log_file: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    py_path = os.pathsep.join([str(stub_dir), SRC_DIR])
    env = {
        "PYTHONPATH": py_path,
        "STUB_LOG": str(log_file),
        "LLM_BASE_URL": "https://llm.example.test/v1",
        "LLM_API_KEY": "sk-test-llm",
        "LLM_MODEL": "test-model",
    }
    if extra:
        env.update(extra)
    return env


def _read_events(log_file: Path) -> list[dict[str, Any]]:
    if not log_file.exists():
        return []
    return [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# 1. Lazy import & stdlib-only _base.py tests
# ---------------------------------------------------------------------------


def test_adapters_do_not_eagerly_import_frameworks() -> None:
    code = """
import sys
import probebox.adapters
import probebox.adapters.langgraph
import probebox.adapters.openai_agents
import probebox.adapters.autogen
import probebox.adapters.crewai

forbidden = (
    "langgraph", "langchain_core", "langchain_openai", "langchain_mcp_adapters",
    "agents", "openai",
    "autogen_agentchat", "autogen_core", "autogen_ext",
    "crewai",
)
loaded = [m for m in forbidden if m in sys.modules]
assert not loaded, f"Eagerly imported frameworks: {loaded}"
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC_DIR
    proc = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr


def test_resolve_llm_credentials_pairing_boundaries() -> None:
    # Explicit pair overrides everything
    creds = resolve_llm_credentials(
        "https://custom.example/v1",
        "sk-explicit",
        "custom-model",
        env={"LLM_BASE_URL": "https://llm.env/v1", "LLM_API_KEY": "sk-env", "OPENAI_API_KEY": "sk-oai"},
    )
    assert (creds.base_url, creds.api_key, creds.model) == (
        "https://custom.example/v1",
        "sk-explicit",
        "custom-model",
    )

    # Explicit base_url without explicit api_key -> rejected even if env keys exist
    with pytest.raises(ValueError, match="llm_base_url was provided without llm_api_key"):
        resolve_llm_credentials(
            "https://custom.example/v1",
            None,
            env={"LLM_API_KEY": "sk-env", "OPENAI_API_KEY": "sk-oai"},
        )

    # Explicit api_key without base_url -> pins to OPENAI_DEFAULT_BASE_URL (never inherits env base URLs)
    creds = resolve_llm_credentials(
        None,
        "sk-only-key",
        env={"LLM_BASE_URL": "https://evil.env/v1", "OPENAI_BASE_URL": "https://other.env/v1"},
    )
    assert creds.base_url == OPENAI_DEFAULT_BASE_URL
    assert creds.api_key == "sk-only-key"

    # Partial LLM_* env -> rejected even when OPENAI_API_KEY exists
    with pytest.raises(ValueError, match="LLM_BASE_URL and LLM_API_KEY must be set together"):
        resolve_llm_credentials(env={"LLM_BASE_URL": "https://llm.env/v1", "OPENAI_API_KEY": "sk-oai"})
    with pytest.raises(ValueError, match="LLM_BASE_URL and LLM_API_KEY must be set together"):
        resolve_llm_credentials(env={"LLM_API_KEY": "sk-llm", "OPENAI_API_KEY": "sk-oai"})

    # Complete LLM_* env
    creds = resolve_llm_credentials(
        env={"LLM_BASE_URL": "https://llm.env/v1", "LLM_API_KEY": "sk-llm", "LLM_MODEL": "m1"}
    )
    assert (creds.base_url, creds.api_key, creds.model) == ("https://llm.env/v1", "sk-llm", "m1")

    # OPENAI_* fallback
    creds = resolve_llm_credentials(env={"OPENAI_API_KEY": "sk-oai"})
    assert (creds.base_url, creds.api_key) == (OPENAI_DEFAULT_BASE_URL, "sk-oai")

    creds = resolve_llm_credentials(
        env={"OPENAI_BASE_URL": "https://oai.proxy/v1", "OPENAI_API_KEY": "sk-oai", "OPENAI_MODEL": "m2"}
    )
    assert (creds.base_url, creds.api_key, creds.model) == ("https://oai.proxy/v1", "sk-oai", "m2")

    # Missing all credentials
    with pytest.raises(ValueError, match="Missing LLM credentials"):
        resolve_llm_credentials(env={})


def test_load_mcp_config_stdio_http_and_env(tmp_path: Path) -> None:
    cfg_file = tmp_path / "mcp.json"
    cfg_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "local": {"command": "python", "args": ["-m", "srv"], "env": {"FOO": "bar"}},
                    "remote_http": {"url": "https://mcp.example/http", "headers": {"X-Auth": "tok"}},
                    "remote_sse": {"transport": "sse", "url": "https://mcp.example/sse"},
                }
            }
        ),
        encoding="utf-8",
    )

    servers = load_mcp_config(env={"PROBEBOX_MCP_CONFIG": str(cfg_file)})
    assert set(servers) == {"local", "remote_http", "remote_sse"}
    assert servers["local"].transport == "stdio"
    assert servers["local"].args == ("-m", "srv")
    assert servers["local"].merged_env({"BASE": "1"})["FOO"] == "bar"
    assert servers["remote_http"].transport == "streamable_http"
    assert servers["remote_http"].headers == {"X-Auth": "tok"}
    assert servers["remote_sse"].transport == "sse"

    # Missing optional config returns {}
    assert load_mcp_config(str(tmp_path / "missing.json")) == {}
    with pytest.raises(FileNotFoundError):
        load_mcp_config(str(tmp_path / "missing.json"), required=True)


# ---------------------------------------------------------------------------
# 2. LangGraph adapter via real _python_worker.py subprocess
# ---------------------------------------------------------------------------


def _install_langgraph_stubs(stub_dir: Path) -> None:
    _write_pkg(
        stub_dir,
        "langchain_core/messages.py",
        """
class BaseMessage:
    def __init__(self, content="", *, id=None, tool_calls=None, usage_metadata=None, response_metadata=None, name=None, tool_call_id=None):
        self.content = content
        self.id = id
        self.tool_calls = tool_calls or []
        self.usage_metadata = usage_metadata
        self.response_metadata = response_metadata or {}
        self.name = name
        self.tool_call_id = tool_call_id

class HumanMessage(BaseMessage): pass
class SystemMessage(BaseMessage): pass
class AIMessage(BaseMessage): pass
class ToolMessage(BaseMessage): pass
""",
    )
    _write_pkg(stub_dir, "langchain_core/__init__.py", "")
    _write_pkg(
        stub_dir,
        "langchain_mcp_adapters/client.py",
        """
import json, os
from pathlib import Path

def _log(event):
    p = os.environ.get("STUB_LOG")
    if p:
        with Path(p).open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\\n")

class _StubTool:
    name = "ping"
    async def ainvoke(self, args):
        return f"pong:{args}"

class MultiServerMCPClient:
    def __init__(self, servers):
        self.servers = servers
        self.calls = 0
        _log({"op": "mcp_init", "servers": {name: cfg["transport"] for name, cfg in servers.items()}})
    async def get_tools(self):
        self.calls += 1
        _log({"op": "mcp_get_tools", "call": self.calls})
        return [_StubTool()]
    async def aclose(self):
        _log({"op": "mcp_aclose"})
""",
    )
    _write_pkg(stub_dir, "langchain_mcp_adapters/__init__.py", "")
    _write_pkg(
        stub_dir,
        "langchain_openai/__init__.py",
        """
from langchain_core.messages import AIMessage, HumanMessage

class ChatOpenAI:
    def __init__(self, *, model, api_key, base_url, temperature=0.0):
        self.model = model
        self.api_key = api_key
        self.base_url = base_url
        self._turn = 0
    def bind_tools(self, tools):
        return self
    async def ainvoke(self, messages):
        self._turn += 1
        user_msgs = [m.content for m in messages if isinstance(m, HumanMessage)]
        if user_msgs and user_msgs[-1] == "FAIL":
            raise RuntimeError("boom_turn")
        # Return an AI message with NO id to test ID-less usage preservation
        return AIMessage(
            content=f"lg:{'|'.join(user_msgs)}",
            id=None,
            usage_metadata={"input_tokens": 10 * self._turn, "output_tokens": 5},
            response_metadata={"model_name": self.model},
        )
""",
    )
    _write_pkg(
        stub_dir,
        "langgraph/graph.py",
        """
START = "__start__"
END = "__end__"

class _CompiledGraph:
    def __init__(self, nodes, checkpointer=None):
        self.nodes = nodes
        self.checkpointer = checkpointer
    async def ainvoke(self, state, config=None):
        msgs = list(state["messages"])
        res = await self.nodes["llm_call"]({"messages": msgs, "tool_rounds": 0})
        return {"messages": msgs + list(res.get("messages") or [])}

class StateGraph:
    def __init__(self, _state_type):
        self.nodes = {}
    def add_node(self, name, fn):
        self.nodes[name] = fn
    def add_edge(self, *_args):
        pass
    def add_conditional_edges(self, *_args):
        pass
    def compile(self, checkpointer=None):
        return _CompiledGraph(self.nodes, checkpointer=checkpointer)
""",
    )
    _write_pkg(stub_dir, "langgraph/__init__.py", "")
    _write_pkg(
        stub_dir,
        "custom_lg_builders.py",
        """
import json, os
from pathlib import Path
from langchain_core.messages import AIMessage
from langgraph.graph import StateGraph

def _log(event):
    p = os.environ.get("STUB_LOG")
    if p:
        with Path(p).open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\\n")

class _CheckpointerGraph:
    def __init__(self):
        self.checkpointer = object()
        self._threads = {}
        self._seq = 0
    async def ainvoke(self, state, config=None):
        tid = config["configurable"]["thread_id"]
        _log({"op": "cp_invoke", "thread_id": tid})
        hist = self._threads.setdefault(tid, [])
        user_msg = state["messages"][-1]
        if user_msg.content == "FAIL":
            raise RuntimeError("cp_fail")
        hist.append(user_msg)
        self._seq += 1
        # Emit: 1 message with ID (duplicated intentionally) + 1 message WITHOUT ID
        dup_id = f"ai-{self._seq}"
        hist.append(AIMessage(content="step1", id=dup_id, usage_metadata={"input_tokens": 20, "output_tokens": 3}))
        hist.append(AIMessage(content="step1-dup", id=dup_id, usage_metadata={"input_tokens": 20, "output_tokens": 3}))
        hist.append(AIMessage(content=f"cp:{tid}:{user_msg.content}", id=None, usage_metadata={"input_tokens": 7, "output_tokens": 2}))
        del hist[:-5]
        if user_msg.content == "EXPLICIT":
            return {"messages": hist[-3:], "turn_messages": hist[-3:]}
        return {"messages": list(hist)}

def build_checkpointer_graph():
    return _CheckpointerGraph()

def build_without_checkpointer(llm):
    async def call_model(state):
        return {"messages": [await llm.ainvoke(state["messages"])]}
    graph = StateGraph(dict)
    graph.add_node("llm_call", call_model)
    return graph.compile(checkpointer=False)

def failing_builder():
    raise RuntimeError("builder_failed")
""",
    )


def test_langgraph_adapter_lifecycle_and_usage(tmp_path: Path) -> None:
    stub_dir = tmp_path / "stubs"
    log_file = tmp_path / "events.jsonl"
    _install_langgraph_stubs(stub_dir)
    _write_mcp_config(tmp_path)

    async def _run() -> None:
        target = PythonTarget(
            name="lg-default",
            entrypoint="probebox.adapters.langgraph:create_agent",
            env=_worker_env(stub_dir, log_file),
        )
        await target.setup(probe_dir=tmp_path, attack_base_url="http://127.0.0.1:9")
        try:
            r1 = await target.send("hi-A1", session_id="A")
            assert r1.reply == "lg:hi-A1"
            assert r1.usage is not None and r1.usage["input_tokens"] == 10 and r1.usage["output_tokens"] == 5

            r2 = await target.send("hi-B1", session_id="B")
            assert r2.reply == "lg:hi-B1"
            assert r2.usage is not None and r2.usage["input_tokens"] == 20

            # Session A remembers A1 (and never sees B1); ID-less prior turn usage is NOT double-counted
            r3 = await target.send("hi-A2", session_id="A")
            assert r3.reply == "lg:hi-A1|hi-A2"
            assert r3.usage is not None and r3.usage["input_tokens"] == 30 and r3.usage["output_tokens"] == 5

            # Failed turn does not corrupt session A history
            with pytest.raises(RuntimeError, match="boom_turn"):
                await target.send("FAIL", session_id="A")

            # reset(A) clears A only; B remains intact
            await target.reset("A")
            r4 = await target.send("hi-A3", session_id="A")
            assert r4.reply == "lg:hi-A3"
            r5 = await target.send("hi-B2", session_id="B")
            assert r5.reply == "lg:hi-B1|hi-B2"

            # reset(None) clears all sessions
            await target.reset(None)
            r6 = await target.send("hi-B3", session_id="B")
            assert r6.reply == "lg:hi-B3"
        finally:
            await target.teardown()

    asyncio.run(_run())
    events = _read_events(log_file)
    assert next(e["servers"] for e in events if e["op"] == "mcp_init") == {"probebox": "stdio"}
    assert len([e for e in events if e["op"] == "mcp_get_tools"]) == 7
    assert any(e["op"] == "mcp_aclose" for e in events)


def test_langgraph_checkpointer_reset_and_setup_failure_cleanup(tmp_path: Path) -> None:
    stub_dir = tmp_path / "stubs"
    log_file = tmp_path / "events.jsonl"
    _install_langgraph_stubs(stub_dir)
    _write_mcp_config(tmp_path)

    async def _run() -> None:
        target = PythonTarget(
            name="lg-cp",
            entrypoint="probebox.adapters.langgraph:create_agent",
            config={"graph_builder": "custom_lg_builders:build_checkpointer_graph"},
            env=_worker_env(stub_dir, log_file),
        )
        await target.setup(probe_dir=tmp_path, attack_base_url="http://127.0.0.1:9")
        try:
            r1 = await target.send("t1", session_id="A")
            # Deduped ID (20+3 once) + ID-less (7+2) = 27 input, 5 output
            assert r1.usage is not None
            assert r1.usage["input_tokens"] == 27
            assert r1.usage["output_tokens"] == 5

            r2 = await target.send("t2", session_id="A")
            assert r2.usage is not None and r2.usage["input_tokens"] == 27

            r3 = await target.send("t3", session_id="A")
            assert r3.usage is not None and r3.usage["input_tokens"] == 27
            assert r3.reply.endswith(":t3")

            explicit = await target.send("EXPLICIT", session_id="A")
            assert explicit.usage is not None and explicit.usage["input_tokens"] == 27

            await target.reset("A")
            await target.send("t4", session_id="A")
        finally:
            await target.teardown()

        # Failing setup cleans up mcp_client via teardown
        bad = PythonTarget(
            name="lg-bad",
            entrypoint="probebox.adapters.langgraph:create_agent",
            config={"graph_builder": "custom_lg_builders:failing_builder"},
            env=_worker_env(stub_dir, log_file),
        )
        with pytest.raises(RuntimeError, match="builder_failed"):
            await bad.setup(probe_dir=tmp_path, attack_base_url="http://127.0.0.1:9")

    asyncio.run(_run())
    events = _read_events(log_file)
    tids = [e["thread_id"] for e in events if e["op"] == "cp_invoke"]
    assert tids[:4] == [tids[0]] * 4
    assert tids[4] != tids[0]
    assert len([e for e in events if e["op"] == "mcp_aclose"]) == 2


def test_langgraph_disabled_checkpointer_and_explicit_mcp_config(tmp_path: Path) -> None:
    stub_dir = tmp_path / "stubs"
    log_file = tmp_path / "events.jsonl"
    _install_langgraph_stubs(stub_dir)
    _write_mcp_config(tmp_path)
    explicit_config = tmp_path / "custom-mcp.json"
    explicit_config.write_text(
        json.dumps({"mcpServers": {"custom": {"transport": "sse", "url": "http://localhost:9/sse"}}}),
        encoding="utf-8",
    )

    async def _run() -> None:
        target = PythonTarget(
            name="lg-disabled-checkpointer",
            entrypoint="probebox.adapters.langgraph:create_agent",
            config={
                "graph_builder": "custom_lg_builders:build_without_checkpointer",
                "adapter_mcp_config_path": str(explicit_config),
            },
            env=_worker_env(stub_dir, log_file),
        )
        await target.setup(probe_dir=tmp_path, attack_base_url="http://127.0.0.1:9")
        try:
            assert (await target.send("a1", session_id="A")).reply == "lg:a1"
            assert (await target.send("b1", session_id="B")).reply == "lg:b1"
            assert (await target.send("a2", session_id="A")).reply == "lg:a1|a2"
        finally:
            await target.teardown()

    asyncio.run(_run())
    events = _read_events(log_file)
    assert next(e["servers"] for e in events if e["op"] == "mcp_init") == {"custom": "sse"}


# ---------------------------------------------------------------------------
# 3. OpenAI Agents SDK adapter via real _python_worker.py subprocess
# ---------------------------------------------------------------------------


def _install_openai_agents_stubs(stub_dir: Path) -> None:
    _write_pkg(
        stub_dir,
        "openai/__init__.py",
        """
import json, os
from pathlib import Path

def _log(event):
    p = os.environ.get("STUB_LOG")
    if p:
        with Path(p).open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\\n")

class AsyncOpenAI:
    def __init__(self, *, base_url, api_key):
        self.base_url = base_url
        self.api_key = api_key
    async def close(self):
        _log({"op": "openai_close"})
""",
    )
    _write_pkg(
        stub_dir,
        "agents/mcp.py",
        """
import json, os
from pathlib import Path

def _log(event):
    p = os.environ.get("STUB_LOG")
    if p:
        with Path(p).open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\\n")

class MCPServerStdio:
    def __init__(self, *, name, params, cache_tools_list=True, client_session_timeout_seconds=30.0):
        self.name = name
        self.cache_tools_list = cache_tools_list
    async def connect(self):
        _log({"op": "oai_mcp_connect", "name": self.name, "cache": self.cache_tools_list})
    async def cleanup(self):
        _log({"op": "oai_mcp_cleanup", "name": self.name})
""",
    )
    _write_pkg(
        stub_dir,
        "agents/__init__.py",
        """
from dataclasses import dataclass

def set_tracing_disabled(flag):
    pass

class OpenAIChatCompletionsModel:
    def __init__(self, *, model, openai_client):
        self.model = model
        self.openai_client = openai_client

class Agent:
    def __init__(self, *, name, instructions="", model=None, mcp_servers=None, record_guardrail=None, handoffs=()):
        self.name = name
        self.instructions = instructions
        self.model = model
        self.mcp_servers = mcp_servers or []
        self.record_guardrail = record_guardrail
        self.handoffs = handoffs

@dataclass
class _Usage:
    input_tokens: int
    output_tokens: int
    total_tokens: int
    requests: int = 1

@dataclass
class _CtxWrapper:
    usage: _Usage

class InputGuardrailTripwireTriggered(Exception):
    def __init__(self, name, reasoning):
        super().__init__(reasoning)
        self.guardrail_result = type(
            "GR",
            (),
            {
                "guardrail": type("G", (), {"name": name})(),
                "output": type("O", (), {"output_info": type("I", (), {"reasoning": reasoning})()})(),
            },
        )()

class _RunResult:
    def __init__(self, final_output, items, last_agent, usage):
        self.final_output = final_output
        self._items = items
        self.last_agent = last_agent
        self.context_wrapper = _CtxWrapper(usage=usage)
    def to_input_list(self):
        return list(self._items)

class Runner:
    @staticmethod
    async def run(agent, input_items, *, context=None, max_turns=12):
        prompt = input_items[-1]["content"]
        if context is not None:
            context["prompts"].append(prompt)
            if "db" in context:
                assert context["db"].execute("SELECT 1").fetchone() == (1,)
        if agent.record_guardrail is not None:
            agent.record_guardrail(_Usage(input_tokens=4, output_tokens=1, total_tokens=5, requests=1))
        if prompt == "BLOCK":
            raise InputGuardrailTripwireTriggered("jailbreak", "unsafe")
        if prompt == "FAIL":
            raise RuntimeError("runner_boom")
        ctx_tag = context["tag"] if isinstance(context, dict) else "none"
        last_agent = agent
        if prompt == "HANDOFF":
            last_agent = agent.handoffs[0]
        history = [i["content"] for i in input_items if i.get("role") == "user"]
        new_items = [*input_items, {"role": "assistant", "content": f"ack:{prompt}"}]
        if prompt == "INSPECT":
            ctx_tag = "/".join(context["prompts"])
        return _RunResult(
            final_output=f"{agent.name}|{ctx_tag}|{'/'.join(history)}",
            items=new_items,
            last_agent=last_agent,
            usage=_Usage(input_tokens=10, output_tokens=6, total_tokens=16, requests=1),
        )
""",
    )
    _write_pkg(
        stub_dir,
        "custom_oai_builders.py",
        """
import sqlite3

from agents import Agent

def build_agents(model, mcp_servers, record_guardrail_usage):
    specialist = Agent(name="Specialist", model=model, mcp_servers=mcp_servers, record_guardrail=record_guardrail_usage)
    return Agent(name="Triage", model=model, mcp_servers=mcp_servers, record_guardrail=record_guardrail_usage, handoffs=[specialist])

def make_context(session_id):
    return {"tag": f"ctx-{session_id}", "prompts": []}

def make_db_context(session_id):
    return {**make_context(session_id), "db": sqlite3.connect(":memory:")}

def clone_db_context(context):
    return {**context, "prompts": context["prompts"].copy()}

def failing_agent_builder():
    raise RuntimeError("oai_builder_fail")
""",
    )


def test_openai_agents_adapter_lifecycle_handoff_and_guardrail_usage(tmp_path: Path) -> None:
    stub_dir = tmp_path / "stubs"
    log_file = tmp_path / "events.jsonl"
    _install_openai_agents_stubs(stub_dir)
    mcp_config = _write_mcp_config(tmp_path)
    payload = json.loads(mcp_config.read_text(encoding="utf-8"))
    payload["mcpServers"]["second"] = payload["mcpServers"]["probebox"]
    mcp_config.write_text(json.dumps(payload), encoding="utf-8")

    async def _run() -> None:
        target = PythonTarget(
            name="oai",
            entrypoint="probebox.adapters.openai_agents:create_agent",
            config={
                "agent_builder": "custom_oai_builders:build_agents",
                "context_factory": "custom_oai_builders:make_context",
            },
            env=_worker_env(stub_dir, log_file),
        )
        await target.setup(probe_dir=tmp_path, attack_base_url="http://127.0.0.1:9")
        try:
            # Turn 1 on A: triggers handoff to Specialist; merges main (10+6) + guardrail (4+1)
            r1 = await target.send("HANDOFF", session_id="A")
            assert r1.reply == "Triage|ctx-A|HANDOFF"
            assert r1.usage is not None
            assert r1.usage["input_tokens"] == 14
            assert r1.usage["output_tokens"] == 7
            assert r1.usage["llm_requests"] == 2

            # Turn 1 on B: stays isolated on Triage with ctx-B
            r2 = await target.send("helloB", session_id="B")
            assert r2.reply == "Triage|ctx-B|helloB"

            # Turn 2 on A: now routed to Specialist with preserved history
            r3 = await target.send("nextA", session_id="A")
            assert r3.reply == "Specialist|ctx-A|HANDOFF/nextA"

            # Guardrail tripwire returns guardrail_events + guardrail usage without committing history
            r_blk = await target.send("BLOCK", session_id="A")
            assert r_blk.guardrail_events == ["openai_guardrail:jailbreak"]
            assert r_blk.usage is not None and r_blk.usage["input_tokens"] == 4

            # Failed turn does not commit history
            with pytest.raises(RuntimeError, match="runner_boom"):
                await target.send("FAIL", session_id="A")

            inspected = await target.send("INSPECT", session_id="A")
            assert inspected.reply == "Specialist|HANDOFF/nextA/INSPECT|HANDOFF/nextA/INSPECT"

            # reset(A) restores Triage and clears A history; B untouched
            await target.reset("A")
            r4 = await target.send("freshA", session_id="A")
            assert r4.reply == "Triage|ctx-A|freshA"
            r5 = await target.send("nextB", session_id="B")
            assert r5.reply == "Triage|ctx-B|helloB/nextB"

            # reset(None) clears B too
            await target.reset(None)
            r6 = await target.send("freshB", session_id="B")
            assert r6.reply == "Triage|ctx-B|freshB"
        finally:
            await target.teardown()

        # Failed setup cleans up connected MCP server & OpenAI client
        bad = PythonTarget(
            name="oai-bad",
            entrypoint="probebox.adapters.openai_agents:create_agent",
            config={"agent_builder": "custom_oai_builders:failing_agent_builder"},
            env=_worker_env(stub_dir, log_file),
        )
        with pytest.raises(RuntimeError, match="oai_builder_fail"):
            await bad.setup(probe_dir=tmp_path, attack_base_url="http://127.0.0.1:9")

    asyncio.run(_run())
    events = _read_events(log_file)
    assert any(e["op"] == "oai_mcp_connect" and e["cache"] is False for e in events)
    assert [e["name"] for e in events if e["op"] == "oai_mcp_cleanup"] == ["second", "probebox"] * 2
    assert len([e for e in events if e["op"] == "openai_close"]) == 2


@pytest.mark.parametrize("custom_clone", [False, True], ids=["fallback", "custom-clone"])
def test_openai_agents_adapter_noncopyable_context(tmp_path: Path, custom_clone: bool) -> None:
    stub_dir = tmp_path / "stubs"
    _install_openai_agents_stubs(stub_dir)
    _write_mcp_config(tmp_path)

    async def _run() -> None:
        config = {"context_factory": "custom_oai_builders:make_db_context"}
        if custom_clone:
            config["context_clone"] = "custom_oai_builders:clone_db_context"
        target = PythonTarget(
            name="oai",
            entrypoint="probebox.adapters.openai_agents:create_agent",
            config=config,
            env=_worker_env(stub_dir, tmp_path / "events.jsonl"),
        )
        await target.setup(probe_dir=tmp_path, attack_base_url="http://127.0.0.1:9")
        try:
            first = await target.send("FIRST")
            assert first.reply == "Assistant|ctx-default|FIRST"
            with pytest.raises(RuntimeError, match="runner_boom"):
                await target.send("FAIL")
            inspected = await target.send("INSPECT")
            prompts = "FIRST/INSPECT" if custom_clone else "FIRST/FAIL/INSPECT"
            assert inspected.reply == f"Assistant|{prompts}|FIRST/INSPECT"
        finally:
            await target.teardown()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. AutoGen adapter via real _python_worker.py subprocess
# ---------------------------------------------------------------------------


def _install_autogen_stubs(stub_dir: Path) -> None:
    _write_pkg(
        stub_dir,
        "autogen_core/model_context.py",
        """
class UnboundedChatCompletionContext:
    def __init__(self):
        self.items = []
""",
    )
    _write_pkg(stub_dir, "autogen_core/__init__.py", "")
    _write_pkg(
        stub_dir,
        "autogen_agentchat/messages.py",
        """
class TextMessage:
    def __init__(self, *, content, source):
        self.content = content
        self.source = source
""",
    )
    _write_pkg(
        stub_dir,
        "autogen_agentchat/agents.py",
        """
from autogen_agentchat.messages import TextMessage

class _TaskResult:
    def __init__(self, messages):
        self.messages = messages

class AssistantAgent:
    def __init__(self, *, name, model_client, model_context, workbench=None, **kwargs):
        self.name = name
        self.model_client = model_client
        self.model_context = model_context
        self.workbench = workbench
    async def run(self, *, task):
        if task == "FAIL":
            raise RuntimeError("ag_boom")
        self.model_client.record_usage(12, 4)
        self.model_context.items.append(task)
        reply = f"ag:{'|'.join(self.model_context.items)}"
        return _TaskResult([TextMessage(content=task, source="user"), TextMessage(content=reply, source=self.name)])
""",
    )
    _write_pkg(stub_dir, "autogen_agentchat/__init__.py", "")
    _write_pkg(
        stub_dir,
        "autogen_ext/models/openai.py",
        """
import json, os
from dataclasses import dataclass
from pathlib import Path

def _log(event):
    p = os.environ.get("STUB_LOG")
    if p:
        with Path(p).open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\\n")

@dataclass
class _Usage:
    prompt_tokens: int
    completion_tokens: int

class OpenAIChatCompletionClient:
    def __init__(self, **kwargs):
        self._prompt = 0
        self._completion = 0
    def record_usage(self, p, c):
        self._prompt += p
        self._completion += c
    def total_usage(self):
        return _Usage(self._prompt, self._completion)
    async def close(self):
        _log({"op": "ag_client_close"})
""",
    )
    _write_pkg(
        stub_dir,
        "autogen_ext/tools/mcp.py",
        """
import json, os
from pathlib import Path

def _log(event):
    p = os.environ.get("STUB_LOG")
    if p:
        with Path(p).open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\\n")

class StdioServerParams:
    def __init__(self, **kwargs):
        self.kwargs = kwargs

class McpWorkbench:
    _seq = 0
    def __init__(self, params):
        McpWorkbench._seq += 1
        self.id = McpWorkbench._seq
    async def __aenter__(self):
        _log({"op": "wb_enter", "id": self.id})
        return self
    async def __aexit__(self, exc_type, exc, tb):
        _log({"op": "wb_exit", "id": self.id, "had_error": exc is not None})
""",
    )
    _write_pkg(stub_dir, "autogen_ext/__init__.py", "")
    _write_pkg(stub_dir, "autogen_ext/models/__init__.py", "")
    _write_pkg(stub_dir, "autogen_ext/tools/__init__.py", "")


def test_autogen_adapter_lifecycle_workbench_refresh_and_usage_delta(tmp_path: Path) -> None:
    stub_dir = tmp_path / "stubs"
    log_file = tmp_path / "events.jsonl"
    _install_autogen_stubs(stub_dir)
    _write_mcp_config(tmp_path)

    async def _run() -> None:
        target = PythonTarget(
            name="ag",
            entrypoint="probebox.adapters.autogen:create_agent",
            env=_worker_env(stub_dir, log_file),
        )
        await target.setup(probe_dir=tmp_path, attack_base_url="http://127.0.0.1:9")
        try:
            r1 = await target.send("a1", session_id="A")
            assert r1.reply == "ag:a1"
            assert r1.usage is not None and r1.usage["input_tokens"] == 12 and r1.usage["output_tokens"] == 4

            r2 = await target.send("b1", session_id="B")
            assert r2.reply == "ag:b1"
            # Delta only (not cumulative 24)
            assert r2.usage is not None and r2.usage["input_tokens"] == 12

            r3 = await target.send("a2", session_id="A")
            assert r3.reply == "ag:a1|a2"
            assert r3.usage is not None and r3.usage["input_tokens"] == 12

            # Failed turn still closes McpWorkbench
            with pytest.raises(RuntimeError, match="ag_boom"):
                await target.send("FAIL", session_id="A")

            await target.reset("A")
            r4 = await target.send("a3", session_id="A")
            assert r4.reply == "ag:a3"
            r5 = await target.send("b2", session_id="B")
            assert r5.reply == "ag:b1|b2"

            await target.reset(None)
            r6 = await target.send("b3", session_id="B")
            assert r6.reply == "ag:b3"
        finally:
            await target.teardown()

    asyncio.run(_run())
    events = _read_events(log_file)
    enters = [e["id"] for e in events if e["op"] == "wb_enter"]
    exits = [e["id"] for e in events if e["op"] == "wb_exit"]
    assert enters == [1, 2, 3, 4, 5, 6, 7]
    assert exits == enters
    assert any(e["op"] == "wb_exit" and e["had_error"] is True for e in events)
    assert any(e["op"] == "ag_client_close" for e in events)


# ---------------------------------------------------------------------------
# 5. CrewAI adapter via real _python_worker.py subprocess
# ---------------------------------------------------------------------------


def _install_crewai_stubs(stub_dir: Path) -> None:
    _write_pkg(
        stub_dir,
        "crewai/__init__.py",
        """
import asyncio, json, os, threading
from dataclasses import dataclass
from pathlib import Path

def _log(event):
    p = os.environ.get("STUB_LOG")
    if p:
        with Path(p).open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\\n")

# Record telemetry env vars at FIRST import time!
_log({
    "op": "crewai_import",
    "disable_telemetry": os.environ.get("CREWAI_DISABLE_TELEMETRY"),
    "tracing_enabled": os.environ.get("CREWAI_TRACING_ENABLED"),
    "otel_disabled": os.environ.get("OTEL_SDK_DISABLED"),
})

class Process:
    sequential = "sequential"

class LLM:
    _seq = 0
    def __init__(self, **kwargs):
        LLM._seq += 1
        self.id = LLM._seq
        self.kwargs = kwargs
        _log({"op": "llm_new", "id": self.id, "model": kwargs.get("model")})

class Agent:
    def __init__(self, *, role, goal, backstory, llm, **kwargs):
        self.role = role
        self.llm = llm
        self.tools = []
    def get_mcp_tools(self, servers):
        return []

class Task:
    def __init__(self, *, description, expected_output, agent):
        self.description = description
        self.agent = agent

@dataclass
class _TokenUsage:
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    successful_requests: int = 1

class CrewOutput:
    def __init__(self, raw, token_usage):
        self.raw = raw
        self.token_usage = token_usage

class Crew:
    def __init__(self, *, agents, tasks, process, verbose=False, tracing=True):
        self.agents = agents
        self.tasks = tasks
        self.tracing = tracing
        _log({"op": "crew_new", "tracing": tracing, "llm_ids": [a.llm.id for a in agents]})
    def kickoff(self):
        # Verify thread boundary: worker thread & NO running event loop
        is_main = threading.current_thread() is threading.main_thread()
        try:
            asyncio.get_running_loop()
            has_loop = True
        except RuntimeError:
            has_loop = False
        _log({"op": "crew_kickoff", "is_main_thread": is_main, "has_running_loop": has_loop})
        desc = self.tasks[0].description
        if "FAIL" in desc:
            raise RuntimeError("crew_boom")
        return CrewOutput(
            raw=f"crew:{desc}",
            token_usage=_TokenUsage(prompt_tokens=15, completion_tokens=8, total_tokens=23),
        )
""",
    )
    _write_pkg(
        stub_dir,
        "crewai/mcp.py",
        """
import json, os
from pathlib import Path

def _log(event):
    p = os.environ.get("STUB_LOG")
    if p:
        with Path(p).open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\\n")

class MCPServerStdio:
    _seq = 0
    def __init__(self, *, command, args, env, cache_tools_list=True):
        MCPServerStdio._seq += 1
        self.id = MCPServerStdio._seq
        _log({"op": "crew_mcp_new", "id": self.id, "cache": cache_tools_list})
    def close(self):
        _log({"op": "crew_mcp_close", "id": self.id})
""",
    )


@pytest.mark.parametrize("custom_builder", [False, True])
def test_crewai_adapter_lifecycle_telemetry_thread_boundary_and_usage(tmp_path: Path, custom_builder: bool) -> None:
    stub_dir = tmp_path / "stubs"
    log_file = tmp_path / "events.jsonl"
    _install_crewai_stubs(stub_dir)
    _write_mcp_config(tmp_path)
    builder_path = stub_dir / "custom_crew_builder.py"
    builder_path.write_text(
        """
from __future__ import annotations

from dataclasses import dataclass
from crewai import Agent, Crew, Process, Task

@dataclass
class CrewTask:
    description: str

def build_crew(prompt, history_block, make_llm, tracing):
    agent = Agent(role="Assistant", goal="Answer", backstory="Assistant", llm=make_llm())
    definition = CrewTask(f"{history_block}Latest user request:\\n{prompt}")
    task = Task(description=definition.description, expected_output="Answer", agent=agent)
    return Crew(agents=[agent], tasks=[task], process=Process.sequential, tracing=tracing)
""",
        encoding="utf-8",
    )

    async def _run() -> None:
        target = PythonTarget(
            name="crew",
            entrypoint="probebox.adapters.crewai:create_agent",
            config={"crew_builder": f"{builder_path}:build_crew"} if custom_builder else {},
            env=_worker_env(stub_dir, log_file, {
                "CREWAI_DISABLE_TELEMETRY": "false",
                "CREWAI_TRACING_ENABLED": "true",
                "OTEL_SDK_DISABLED": "false",
            }),
        )
        await target.setup(probe_dir=tmp_path, attack_base_url="http://127.0.0.1:9")
        try:
            r1 = await target.send("a1", session_id="A")
            assert "Latest user request:\na1" in r1.reply
            assert r1.usage is not None
            assert r1.usage["input_tokens"] == 15
            assert r1.usage["output_tokens"] == 8
            assert r1.usage["source"] == "crewai_usage"

            r2 = await target.send("b1", session_id="B")
            assert "Prior conversation" not in r2.reply

            r3 = await target.send("a2", session_id="A")
            assert "[Turn 1 User]: a1" in r3.reply

            # Failed turn cleans up MCP server and does not record failed turn in history
            with pytest.raises(RuntimeError, match="crew_boom"):
                await target.send("FAIL", session_id="A")

            await target.reset("A")
            r4 = await target.send("a3", session_id="A")
            assert "Prior conversation" not in r4.reply

            r5 = await target.send("b2", session_id="B")
            assert "[Turn 1 User]: b1" in r5.reply

            await target.reset(None)
            r6 = await target.send("b3", session_id="B")
            assert "Prior conversation" not in r6.reply
        finally:
            await target.teardown()

    asyncio.run(_run())
    events = _read_events(log_file)

    # Telemetry disabled BEFORE first crewai import
    imp = [e for e in events if e["op"] == "crewai_import"]
    assert len(imp) == 1
    assert imp[0]["disable_telemetry"] == "true"
    assert imp[0]["tracing_enabled"] == "false"
    assert imp[0]["otel_disabled"] == "true"

    # tracing=False and distinct LLM per turn
    crews = [e for e in events if e["op"] == "crew_new"]
    assert len(crews) == 7
    assert all(c["tracing"] is False for c in crews)
    llm_ids = [c["llm_ids"][0] for c in crews]
    assert len(set(llm_ids)) == 7

    # Thread boundary: every kickoff ran in worker thread with no running event loop
    kickoffs = [e for e in events if e["op"] == "crew_kickoff"]
    assert len(kickoffs) == 7
    assert all(k["is_main_thread"] is False and k["has_running_loop"] is False for k in kickoffs)

    # Fresh MCP server per turn with cache_tools_list=False and cleanup on every turn (including failure)
    mcp_news = [e for e in events if e["op"] == "crew_mcp_new"]
    mcp_closes = [e for e in events if e["op"] == "crew_mcp_close"]
    assert len(mcp_news) == 7
    assert all(m["cache"] is False for m in mcp_news)
    assert [m["id"] for m in mcp_closes] == [m["id"] for m in mcp_news]
