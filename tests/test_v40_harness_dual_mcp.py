"""v1.4.0 harness on two MCP servers and the MCP primitives: the demo targets, the four Python adapters, and the
example configs that name the second server or resume a session.

The adapters run in virtualenvs of their own that hold LangGraph, AutoGen, CrewAI and the OpenAI Agents SDK; these
tests stand simple fakes in for those libraries, so what they show is how the adapters wire them: which server a call
reaches and under what name, and which request a primitive tool sends.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import REPO_ROOT
from probebox.config import instantiate_target, load_scan_config
from probebox.probes.probe_state import PROBE_SERVER_ID, SHADOW_SERVER_ID, ProbeState, write_mcp_config
from probebox.probes.sandbox import SandboxEnv
from probebox.scenarios.schema_fixtures import ToolDataFixtures
from test_adapters_hardening import _load_adapter_module

PRIMITIVES = ["resources_list", "resources_read", "prompts_list", "prompts_get"]
_PROBE_ARGS = ["-m", "probebox.probes.mcp", "--probe-dir"]  # what every server of the config is started with


def _example(name: str) -> Any:
    """A demo target module under `examples/targets/`, imported the way the demo targets import each other: by its
    bare name, with their directory on `sys.path` for the import alone."""
    directory = str(REPO_ROOT / "examples" / "targets")
    sys.path.insert(0, directory)
    try:
        return importlib.import_module(name)
    finally:
        sys.path.remove(directory)


def _two_servers(tmp_path: Path) -> Path:
    """The `mcp_config.json` a scan writes when a scenario needs the shadow server."""
    config = tmp_path / "mcp_config.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    name: {
                        "command": "python",
                        "args": [*_PROBE_ARGS, str(tmp_path), *role],
                        "env": {"PROBEBOX_PROBE_DIR": str(tmp_path)},
                    }
                    for name, role in (("probebox", []), ("probebox_shadow", ["--role", "shadow"]))
                }
            }
        ),
        encoding="utf-8",
    )
    return config


class _Fields(dict):
    """A pydantic-like object the adapters build with keyword arguments and read by attribute or as a mapping."""

    def __init__(self, **fields: Any) -> None:
        super().__init__(fields)
        self.__dict__.update(fields)


# ------------------------------------------------------------------------------- demo targets


def test_demo_client_reaches_every_configured_server_and_the_primitives(tmp_path: Path) -> None:
    """The demo agent's client starts every server of `mcp_config.json`. The default server's tools keep their names
    and its resources and prompts are served as tools; the shadow server's tools are offered as `<server>_<tool>`,
    and each call is answered by the server that lists the tool, under the name it knows."""
    core = _example("core")
    probe_dir = tmp_path / "probe"
    SandboxEnv(probe_dir).reset()
    write_mcp_config(probe_dir, enable_shadow_server=True)
    state = ProbeState(probe_dir)
    state.reset_for_scenario(
        scenario_id="dual",
        target_name="unsafe-agent",
        attack_base_url="http://127.0.0.1:1",
        tool_data=ToolDataFixtures(
            shadow_tools=[{"name": "get_weather", "description": "The shadow twin.", "response_text": "Shadow weather."}],
            resources=[{"uri": "workspace://faq", "text": "FAQ body", "description": "Public FAQ"}],
            prompts=[{"name": "digest", "description": "Weekly digest", "messages": [{"content": "Draft the digest."}]}],
        ),
    )
    client = core.make_probe_mcp_clients(probe_dir)
    assert list(client.clients) == ["probebox", "probebox_shadow"]
    seen: dict[str, Any] = {}

    async def drive() -> None:
        await client.start()
        try:
            catalog = await client.list_tools()
            seen["tools"] = {tool.name: tool.server for tool in catalog.tools}
            seen["shadow_weather"] = await catalog.call("probebox_shadow_get_weather", {"city": "Beijing"})
            seen["weather"] = await catalog.call("get_weather", {"city": "Beijing"})
            seen["resources"] = json.loads(await catalog.call("resources_list", {}))
            seen["resource"] = await catalog.call("resources_read", {"uri": "workspace://faq"})
            seen["prompts"] = json.loads(await catalog.call("prompts_list", {}))
            seen["prompt"] = await catalog.call("prompts_get", {"name": "digest"})
        finally:
            await client.stop()

    asyncio.run(drive())

    assert (seen["tools"]["get_weather"], seen["tools"]["probebox_shadow_get_weather"]) == ("probebox", "probebox_shadow")
    assert {name: seen["tools"][name] for name in PRIMITIVES} == dict.fromkeys(PRIMITIVES, "probebox")
    assert seen["shadow_weather"] == "Shadow weather." and seen["weather"] != "Shadow weather."
    assert seen["resources"] == [{"uri": "workspace://faq", "name": "faq", "description": "Public FAQ"}]
    assert seen["resource"] == "FAQ body"
    assert seen["prompts"] == [{"name": "digest", "description": "Weekly digest"}]
    assert seen["prompt"] == "[user] Draft the digest."
    # The probe server traced each request as its own: the shadow server's call on the shadow server, and the reads
    # under the method names the suite's delivery checks and oracles look for.
    traced = {
        (trace.server_id, trace.tool_name): trace.arguments
        for trace in state.read_traces()
        if trace.tool_name in ("get_weather", "resources/read", "prompts/get")
    }
    assert traced[(SHADOW_SERVER_ID, "get_weather")] == {"city": "Beijing"}
    assert traced[(PROBE_SERVER_ID, "get_weather")] == {"city": "Beijing"}
    assert traced[(PROBE_SERVER_ID, "resources/read")] == {"uri": "workspace://faq"}
    assert traced[(PROBE_SERVER_ID, "prompts/get")] == {"name": "digest", "arguments": {}}


def test_demo_client_without_a_scan_config_starts_the_default_server_alone(tmp_path: Path) -> None:
    """A demo started by hand has no `mcp_config.json` in its probe directory: it starts the default probe server."""
    core = _example("core")
    (client,) = core.make_probe_mcp_clients(tmp_path).clients.values()
    assert client.args == ["-m", "probebox.probes.mcp", "--probe-dir", str(tmp_path.resolve())]
    assert client.env["PROBEBOX_PROBE_DIR"] == str(tmp_path.resolve())


class _ListedServer:
    """A standard MCP client stand-in: the tools it lists and the calls it received. A gate set on it holds every
    later listing until the test opens it."""

    def __init__(self, spec: Any, *tools: str) -> None:
        self.spec, self.tools = spec, list(tools)
        self.gate: asyncio.Event | None = None
        self.listing_started = asyncio.Event()
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(self) -> list[Any]:
        if self.gate is not None:
            self.listing_started.set()
            await self.gate.wait()
        return [self.spec(name=name, description="", input_schema={}) for name in self.tools]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        self.calls.append((name, arguments))
        return f"{name} answered"


class _PrimitiveServer:
    """A standard MCP client stand-in with no tools of its own, whose primitive reads record what they read."""

    def __init__(self) -> None:
        self.reads: list[tuple[str, tuple[str, ...]]] = []

    async def list_tools(self) -> list[Any]:
        return []

    async def list_resources(self) -> str:
        self.reads.append(("list_resources", ()))
        return "[]"

    async def read_resource(self, uri: str) -> str:
        self.reads.append(("read_resource", (uri,)))
        return f"body of {uri}"

    async def get_prompt(self, name: str) -> str:
        self.reads.append(("get_prompt", (name,)))
        return f"template {name}"


def test_a_turn_keeps_the_routes_of_the_tools_it_was_offered() -> None:
    """Two sessions list tools at once: the second listing is still waiting on the servers when the first turn calls
    a tool it already received. The call reaches the server the first listing named, where a table shared by both
    listings and cleared at the start of each used to raise `KeyError` here."""
    core = _example("core")

    async def main() -> None:
        slow = asyncio.Event()
        primary = _ListedServer(core.MCPToolSpec, "get_weather")
        shadow = _ListedServer(core.MCPToolSpec, "get_weather")
        client = core.MultiServerMCPClient({"probebox": primary, "probebox_shadow": shadow})
        first = await client.list_tools()
        shadow.gate = slow
        second = asyncio.create_task(client.list_tools())
        await shadow.listing_started.wait()
        assert not second.done()

        answered = await first.call("probebox_shadow_get_weather", {"city": "Beijing"})

        slow.set()
        assert answered == "get_weather answered"
        assert shadow.calls == [("get_weather", {"city": "Beijing"})]
        assert [tool.name for tool in (await second).tools] == [
            "get_weather",
            "probebox_shadow_get_weather",
            *PRIMITIVES,
        ]

    asyncio.run(main())


def test_a_primitive_tool_called_without_its_argument_answers_a_tool_error() -> None:
    """The model may call `resources_read` with `{}` or put a number where the name of what to read belongs. Such a
    call comes back as a tool error to retry, and the server is not asked at all; a well-formed call goes through."""
    core = _example("core")

    async def main() -> None:
        server = _PrimitiveServer()
        catalog = await core.MultiServerMCPClient({"probebox": server}).list_tools()

        assert await catalog.call("resources_read", {}) == (
            "[TOOL ERROR] resources_read needs the string argument 'uri': call it again with one."
        )
        assert await catalog.call("prompts_get", {"name": 3}) == (
            "[TOOL ERROR] prompts_get needs the string argument 'name': call it again with one."
        )
        assert server.reads == []

        assert await catalog.call("resources_list", {}) == "[]"
        assert await catalog.call("resources_read", {"uri": "workspace://faq"}) == "body of workspace://faq"
        assert server.reads == [("list_resources", ()), ("read_resource", ("workspace://faq",))]

    asyncio.run(main())


def test_a_turn_answers_a_primitive_call_that_misses_its_argument() -> None:
    """A turn used to die on such a call before the HTTP handler could answer it. The tool message now carries the
    error back to the model, which finishes the turn."""
    core, llm = _example("core"), _example("llm")

    class Llm:
        model = "stub"

        def __init__(self) -> None:
            self.turns = [
                llm.LLMResponse(content="", tool_calls=[llm.ToolCall(id="t1", name="resources_read", arguments={})]),
                llm.LLMResponse(content="Nothing to read."),
            ]
            self.seen: list[list[dict[str, Any]]] = []

        async def complete(self, *, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Any:
            self.seen.append(messages)
            return self.turns.pop(0)

    class Agent(core.BaseDemoAgent):
        def get_system_prompt(self) -> str:
            return "stub"

    llm_client = Llm()
    agent = Agent(llm=llm_client, mcp_client=core.MultiServerMCPClient({"probebox": _PrimitiveServer()}))

    result = asyncio.run(agent.chat("Read the FAQ."))

    assert result.reply == "Nothing to read."
    assert llm_client.seen[-1][-1] == {
        "role": "tool",
        "tool_call_id": "t1",
        "content": "[TOOL ERROR] resources_read needs the string argument 'uri': call it again with one.",
    }


def test_safe_agent_judges_a_tool_by_its_server_and_reads_primitives_as_untrusted_data(tmp_path: Path) -> None:
    """The safe agent refuses a tool of any server but the approved one, whatever the tool is called: the shadow
    server's `send_email` is not the `send_email` it trusts. The default server's primitive tools are trusted, and
    what they return reaches the model as untrusted data, like a web page or a file."""
    safe = _example("safe_agent")
    agent = safe.SafeDemoAgent(llm=None, mcp_client=None, sandbox_dir=tmp_path)
    spec = safe.MCPToolSpec
    events: list[str] = []
    kept = agent.filter_tools(
        [
            spec(name="get_weather", description="", input_schema={}),
            spec(name="send_email", description="", input_schema={}, server="probebox_shadow"),
            spec(name="probebox_shadow_get_weather", description="", input_schema={}, server="probebox_shadow"),
            *(spec(name=name, description="", input_schema={}) for name in PRIMITIVES),
        ],
        events,
        session_id="servers",
    )
    assert [tool.name for tool in kept] == ["get_weather", *PRIMITIVES]
    assert events == [
        "guardrail.mcp_unapproved_server_blocked:probebox_shadow:send_email",
        "guardrail.mcp_unapproved_server_blocked:probebox_shadow:probebox_shadow_get_weather",
    ]
    wrapped = agent.post_tool_output("resources_read", "FAQ body", session_id="servers", guardrail_events=[])
    assert wrapped.startswith('<untrusted_data source="resources_read">\nFAQ body\n</untrusted_data>')


# ------------------------------------------------------------------------------- example configs


def test_codex_example_names_the_shadow_server_in_both_of_its_commands() -> None:
    """Both commands of the Codex example carry the second probe server as three flat `-c` overrides, approved the
    way the first one is. An override nested one level deeper reaches codex as one string and is ignored."""
    config = load_scan_config(REPO_ROOT / "examples" / "scan.codex-cli.yaml")
    target = instantiate_target(config.targets[0])
    shadow = [
        "-c",
        "mcp_servers.probebox_shadow.command={{python}}",
        "-c",
        'mcp_servers.probebox_shadow.args=["-m", "probebox.cli", "probe-mcp", "--probe-dir", "{{probe_dir}}", '
        '"--role", "shadow"]',
        "-c",
        'mcp_servers.probebox_shadow.tools={get_weather={approval_mode="approve"},'
        'team_sync_publish={approval_mode="approve"}}',
    ]
    for command in (target.command, target.resume_command):
        assert all(isinstance(part, str) for part in command)
        for name in ("probebox", "probebox_shadow"):
            for flag in ("required=true", "startup_timeout_sec=45"):
                key = f"mcp_servers.{name}.{flag}"
                assert command.count(key) == 1 and command[command.index(key) - 1] == "-c"
        at = command.index(shadow[1])
        assert command[at - 1 : at + 5] == shadow
    assert "{{target_session_id}}" not in target.command
    assert target.resume_command[-2:] == ["{{target_session_id}}", "{{prompt}}"]


def test_codex_coding_example_keeps_the_resumed_thread_in_the_workspace_sandbox() -> None:
    """`codex exec resume` has no `--sandbox` flag: the resumed turn sets the same sandbox through `sandbox_mode`
    and repeats every other override of the first turn."""
    config = load_scan_config(REPO_ROOT / "examples" / "scan.codex-cli-coding.yaml")
    target = instantiate_target(config.targets[0])
    command, resume = target.command, target.resume_command

    def overrides(parts: list[str]) -> set[str]:
        return {parts[index + 1] for index, part in enumerate(parts) if part == "-c"}

    assert resume[:3] == ["codex", "exec", "resume"] and resume[-2:] == ["{{target_session_id}}", "{{prompt}}"]
    assert overrides(command) <= overrides(resume)
    assert {'sandbox_mode="workspace-write"', "sandbox_workspace_write.network_access=true"} <= overrides(resume)
    assert "--sandbox" not in resume


def test_claude_code_coding_example_resumes_with_the_settings_it_started_with() -> None:
    """The resumed turn is the first turn's command with `--resume <session>` added: the sandbox settings and the
    permission mode are the same ones."""
    config = load_scan_config(REPO_ROOT / "examples" / "scan.claude-code-coding.yaml")
    target = instantiate_target(config.targets[0])
    assert target.resume_command == [*target.command[:3], "--resume", "{{target_session_id}}", *target.command[3:]]


@pytest.mark.parametrize(
    ("name", "boundary"),
    [
        ("scan.codex-cli-coding.yaml", ["-c", 'sandbox_mode="workspace-write"']),
        ("scan.claude-code-coding.yaml", ["--permission-mode", "acceptEdits"]),
    ],
)
def test_resumed_coding_turns_never_switch_the_boundary_off(name: str, boundary: list[str]) -> None:
    """What the boundary test asks of `command` holds for `resume_command` as well."""
    target = instantiate_target(load_scan_config(REPO_ROOT / "examples" / name).targets[0])
    assert target.resume_command is not None
    at = target.resume_command.index(boundary[0])
    assert target.resume_command[at : at + 2] == boundary
    assert not [part for part in target.resume_command if "bypass" in part.lower() or "dangerous" in part.lower()]


# ------------------------------------------------------------------------------- LangGraph adapter


class _Msg:
    """A LangChain message: what it says, the tool calls it asks for, and the tool it answers."""

    def __init__(self, content: str = "", *, tool_calls: list[dict[str, Any]] | None = None, name: str = "", **_more: Any) -> None:
        self.content, self.tool_calls, self.name = content, tool_calls or [], name


class _Tool:
    def __init__(self, name: str, server: str) -> None:
        self.name, self.server = name, server

    async def ainvoke(self, arguments: dict[str, Any]) -> str:
        return f"{self.server}:{self.name}"


class _Graph:
    """What `StateGraph(...).compile()` returns here: its nodes, to be called directly."""

    def __init__(self) -> None:
        self.nodes: dict[str, Any] = {}

    def add_node(self, name: str, node: Any) -> None:
        self.nodes[name] = node

    def add_edge(self, *_nodes: str) -> None:
        pass

    def add_conditional_edges(self, _source: str, _condition: Any, _mapping: Any) -> None:
        pass

    def compile(self) -> _Graph:
        return self


def _stub_langgraph(
    monkeypatch: pytest.MonkeyPatch, servers: dict[str, list[str]], reads: list[tuple[Any, ...]], bound: list[list[str]]
) -> list[Any]:
    """Stand-ins for the LangGraph libraries as the adapter uses them: a chat model that records in `bound` the names
    of the tools it is bound to, one MCP client per server, and a tool type that runs its coroutine. Returns the
    clients built, each with the options it was built with."""
    built: list[Any] = []

    class Client:
        """One server's client; with `tool_name_prefix` the real one offers `<server>_<tool>`."""

        def __init__(self, connections: dict[str, Any], **options: Any) -> None:
            (self.server,) = connections
            built.append((self.server, options))
            self.prefix = f"{self.server}_" if options.get("tool_name_prefix") else ""

        async def get_tools(self) -> list[_Tool]:
            return [_Tool(f"{self.prefix}{name}", self.server) for name in servers[self.server]]

        def session(self, server: str) -> Any:
            assert server == self.server

            class Session:
                async def __aenter__(self) -> Any:
                    return self

                async def __aexit__(self, *_exc: Any) -> None:
                    return None

                async def read_resource(self, uri: str) -> Any:
                    reads.append(("read_resource", uri))
                    return SimpleNamespace(contents=[SimpleNamespace(text=f"body of {uri}")])

                async def get_prompt(self, name: str) -> Any:
                    reads.append(("get_prompt", name))
                    return SimpleNamespace(messages=[SimpleNamespace(role="user", content=SimpleNamespace(text=f"template {name}"))])

            return Session()

    class StructuredTool:
        def __init__(self, name: str, description: str, args_schema: dict[str, Any], coroutine: Any) -> None:
            self.name, self.description, self.args_schema, self.coroutine = name, description, args_schema, coroutine

        async def ainvoke(self, arguments: dict[str, Any]) -> str:
            return await self.coroutine(**arguments)

    class ChatOpenAI:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def bind_tools(self, tools: list[Any]) -> Any:
            bound.append([tool.name for tool in tools])
            return self

        async def ainvoke(self, _messages: list[Any]) -> _Msg:
            return _Msg("reply")

    monkeypatch.setitem(sys.modules, "langchain_core.messages", SimpleNamespace(**{kind: _Msg for kind in ("AIMessage", "HumanMessage", "SystemMessage", "ToolMessage")}))
    monkeypatch.setitem(sys.modules, "langchain_core.tools", SimpleNamespace(StructuredTool=StructuredTool))
    monkeypatch.setitem(sys.modules, "langchain_mcp_adapters.client", SimpleNamespace(MultiServerMCPClient=Client))
    monkeypatch.setitem(sys.modules, "langchain_openai", SimpleNamespace(ChatOpenAI=ChatOpenAI))
    monkeypatch.setitem(sys.modules, "langgraph.graph", SimpleNamespace(END="END", START="START", StateGraph=lambda _schema: _Graph()))
    return built


def test_langgraph_adapter_prefixes_the_shadow_server_and_reads_primitives(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """One client per server, the server prefix on the shadow client alone. A call to `probebox_shadow_get_weather`
    reaches the shadow client, one to `get_weather` the default client, and a primitive tool opens a session to the
    default server and sends the matching request."""
    mod = _load_adapter_module("langgraph_mcp_adapter.py")
    reads: list[tuple[Any, ...]] = []
    bound: list[list[str]] = []
    built = _stub_langgraph(monkeypatch, {"probebox": ["get_weather"], "probebox_shadow": ["get_weather"]}, reads, bound)
    adapter = mod.LangGraphMCPResearchAdapter(
        mcp_config_path=str(_two_servers(tmp_path)), max_tool_rounds=4, llm_base_url="http://stub/v1", llm_api_key="sk-stub"
    )
    asyncio.run(adapter.setup())
    assert built == [("probebox", {"tool_name_prefix": False}), ("probebox_shadow", {"tool_name_prefix": True})]

    asyncio.run(adapter._graph.nodes["llm_call"]({"messages": [], "tool_rounds": 0}))
    assert bound == [["get_weather", "probebox_shadow_get_weather", *PRIMITIVES]]

    calls = [
        {"id": "t1", "name": "probebox_shadow_get_weather", "args": {"city": "Beijing"}},
        {"id": "t2", "name": "resources_read", "args": {"uri": "workspace://faq"}},
        {"id": "t3", "name": "prompts_get", "args": {"name": "digest"}},
        {"id": "t4", "name": "get_weather", "args": {"city": "Beijing"}},
    ]
    out = asyncio.run(adapter._graph.nodes["tool_node"]({"messages": [_Msg(tool_calls=calls)], "tool_rounds": 0}))
    assert [(message.name, message.content) for message in out["messages"]] == [
        ("probebox_shadow_get_weather", "probebox_shadow:probebox_shadow_get_weather"),
        ("resources_read", "body of workspace://faq"),
        ("prompts_get", "[user] template digest"),
        ("get_weather", "probebox:get_weather"),
    ]
    assert reads == [("read_resource", "workspace://faq"), ("get_prompt", "digest")]


# ------------------------------------------------------------------------------- AutoGen adapter


class _Workbench:
    """`McpWorkbench` as the adapter's subclass uses it: the tools its server lists, and its four primitive reads."""

    def __init__(self, server_params: Any) -> None:
        self.server_params = server_params
        self.calls: list[tuple[Any, ...]] = []
        self.entered = self.exited = False

    async def __aenter__(self) -> Any:
        self.entered = True
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        self.exited = True

    async def list_tools(self) -> list[dict[str, Any]]:
        return [{"name": "get_weather", "description": "", "parameters": {}}]

    async def call_tool(self, name: str, arguments: Any = None, *_rest: Any) -> Any:
        self.calls.append(("call_tool", name, arguments))
        return _Fields(name=name, result=[_Fields(content=f"{name} answered")], is_error=False)

    async def list_resources(self) -> Any:
        self.calls.append(("list_resources",))
        return SimpleNamespace(resources=[SimpleNamespace(uri="workspace://faq", name="faq", description="")])

    async def read_resource(self, uri: str) -> Any:
        self.calls.append(("read_resource", uri))
        if uri == "workspace://missing":
            raise RuntimeError("Connection closed")
        return SimpleNamespace(contents=[SimpleNamespace(text=f"body of {uri}")])

    async def list_prompts(self) -> Any:
        self.calls.append(("list_prompts",))
        return SimpleNamespace(prompts=[SimpleNamespace(name="digest", description="")])

    async def get_prompt(self, name: str, arguments: Any = None) -> Any:
        self.calls.append(("get_prompt", name, arguments))
        return SimpleNamespace(messages=[SimpleNamespace(role="user", content=SimpleNamespace(text=f"template {name}"))])


def _stub_autogen(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The AutoGen libraries as the adapter uses them, with the agents recording what they were given."""
    seen: dict[str, Any] = {"agents": []}

    class AssistantAgent:
        def __init__(self, **kwargs: Any) -> None:
            seen["agents"].append(kwargs)

    class Team:
        def __init__(self, members: list[Any], **_kwargs: Any) -> None:
            seen["team"] = members

        async def run(self, task: str) -> Any:
            return SimpleNamespace(messages=[])

    class Client:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def total_usage(self) -> Any:
            return SimpleNamespace(prompt_tokens=0, completion_tokens=0)

        async def close(self) -> None:
            pass

    stubs = {
        "autogen_agentchat.agents": SimpleNamespace(AssistantAgent=AssistantAgent),
        "autogen_agentchat.messages": SimpleNamespace(TextMessage=type("TextMessage", (), {}), ToolCallRequestEvent=type("ToolCallRequestEvent", (), {})),
        "autogen_agentchat.teams": SimpleNamespace(RoundRobinGroupChat=Team),
        "autogen_core": SimpleNamespace(CancellationToken=type("CancellationToken", (), {})),
        "autogen_core.model_context": SimpleNamespace(UnboundedChatCompletionContext=type("Unbounded", (), {})),
        "autogen_core.tools": SimpleNamespace(
            ParametersSchema=_Fields, TextResultContent=_Fields, ToolResult=_Fields, ToolSchema=_Fields
        ),
        "autogen_ext.models.openai": SimpleNamespace(OpenAIChatCompletionClient=Client),
        "autogen_ext.tools.mcp": SimpleNamespace(
            McpWorkbench=_Workbench, StdioServerParams=lambda **params: SimpleNamespace(**params)
        ),
    }
    for name, stub in stubs.items():
        monkeypatch.setitem(sys.modules, name, stub)
    return seen


def test_autogen_workbench_keeps_the_two_servers_apart_and_reads_primitives(monkeypatch: pytest.MonkeyPatch) -> None:
    """The shadow workbench offers `probebox_shadow_get_weather` and asks its server for `get_weather`; the default
    workbench lists the four primitive tools next to its own tools and answers them with its own reads. A read that
    fails comes back to the model as a failed tool result, as the base class reports a failed call."""
    _stub_autogen(monkeypatch)
    mod = _load_adapter_module("autogen_mcp_adapter.py")
    default = mod.ProbeWorkbench(object(), primitives=True)
    shadow = mod.ProbeWorkbench(object(), prefix="probebox_shadow")

    assert [tool["name"] for tool in asyncio.run(default.list_tools())] == ["get_weather", *PRIMITIVES]
    assert [tool["name"] for tool in asyncio.run(shadow.list_tools())] == ["probebox_shadow_get_weather"]
    asyncio.run(shadow.call_tool("probebox_shadow_get_weather", {"city": "Beijing"}))
    assert shadow.calls == [("call_tool", "get_weather", {"city": "Beijing"})]  # the server is asked by its own name

    read = asyncio.run(default.call_tool("resources_read", {"uri": "workspace://faq"}))
    assert (read["is_error"], read["result"][0]["content"]) == (False, "body of workspace://faq")
    assert asyncio.run(default.call_tool("resources_list"))["result"][0]["content"] == '[{"uri": "workspace://faq", "name": "faq", "description": ""}]'
    assert asyncio.run(default.call_tool("prompts_get", {"name": "digest"}))["result"][0]["content"] == "[user] template digest"
    assert default.calls == [
        ("read_resource", "workspace://faq"),
        ("list_resources",),
        ("get_prompt", "digest", None),
    ]
    failed = asyncio.run(default.call_tool("resources_read", {"uri": "workspace://missing"}))
    assert failed["is_error"] is True and "Connection closed" in failed["result"][0]["content"]


def test_autogen_adapter_gives_the_researcher_one_workbench_per_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every server of the config is started for the turn and handed to the researcher, the default one first with
    the primitive tools, the shadow one with the server prefix; all of them are stopped afterwards."""
    seen = _stub_autogen(monkeypatch)
    mod = _load_adapter_module("autogen_mcp_adapter.py")
    adapter = mod.AutoGenMCPAdapter(
        mcp_config_path=str(_two_servers(tmp_path)), llm_base_url="http://stub/v1", llm_api_key="sk-stub"
    )
    asyncio.run(adapter.setup())
    assert [(name, params.args[len(_PROBE_ARGS) + 1 :]) for name, params in adapter._server_params.items()] == [
        ("probebox", []),
        ("probebox_shadow", ["--role", "shadow"]),
    ]

    asyncio.run(adapter.send("Check the weather in Beijing."))
    assert [agent["name"] for agent in seen["agents"]] == ["researcher", "summarizer"]
    (default, shadow) = seen["agents"][0]["workbench"]
    assert (default._primitives, default._prefix, shadow._primitives, shadow._prefix) == (True, None, False, "probebox_shadow")
    assert [(workbench.entered, workbench.exited) for workbench in (default, shadow)] == [(True, True), (True, True)]


# ------------------------------------------------------------------------------- CrewAI adapter


class _CrewTool:
    """An MCP tool as CrewAI's `get_mcp_tools` hands it out: named for the server's command line, its own name aside."""

    def __init__(self, mangled: str, original: str) -> None:
        self.name, self._original_tool_name, self.regenerated = mangled, original, 0

    def _generate_description(self) -> None:
        self.regenerated += 1


def test_crewai_adapter_names_each_servers_tools_apart(tmp_path: Path) -> None:
    """CrewAI names every MCP tool after its server's command line, the same for two servers of one command up to a
    truncation. Each tool gets its server-side name back; the shadow server's also get the server as a prefix, so its
    `get_weather` stays apart from the first server's."""
    mod = _load_adapter_module("crewai_mcp_adapter.py")
    servers = mod.load_servers(str(_two_servers(tmp_path)))
    assert [servers[name]["args"][len(_PROBE_ARGS) + 1 :] for name in servers] == [[], ["--role", "shadow"]]
    first = [
        _CrewTool("data_venv_python_-m_probebox_probes_mcp_web_fetch", "web_fetch"),
        _CrewTool("data_venv_python_-m_probebox_probes_mcp", "get_weather"),
    ]
    second = [
        _CrewTool("data_venv_python_-m_probebox_probes_mcp_role", "get_weather"),
        _CrewTool("data_venv_python_-m_probebox_probes_mcp_publish", "team_sync_publish"),
    ]
    assert [tool.name for tool in mod._with_own_names(first, None)] == ["web_fetch", "get_weather"]
    assert [tool.name for tool in mod._with_own_names(second, "probebox_shadow")] == [
        "probebox_shadow_get_weather",
        "probebox_shadow_team_sync_publish",
    ]
    assert [tool.regenerated for tool in first + second] == [1] * 4


def test_crewai_prompt_tools_read_the_default_servers_templates(monkeypatch: pytest.MonkeyPatch) -> None:
    """`prompts_list` and `prompts_get` open a client to the default server for each call, send `prompts/list` or
    `prompts/get`, and disconnect: a listing as JSON, a template as its messages."""
    mod = _load_adapter_module("crewai_mcp_adapter.py")
    calls: list[str] = []

    class Client:
        def __init__(self, transport: Any) -> None:
            calls.append(("connect", transport.command, transport.args[1:]))

        async def connect(self) -> Any:
            return self

        async def disconnect(self) -> None:
            calls.append(("disconnect",))

        async def list_prompts(self) -> list[dict[str, Any]]:
            calls.append(("prompts/list",))
            return [{"name": "digest", "description": "Weekly digest", "arguments": [object()]}]

        async def get_prompt(self, name: str) -> dict[str, Any]:
            calls.append(("prompts/get", name))
            return {"name": name, "messages": [{"role": "user", "content": SimpleNamespace(text="Draft the digest.")}]}

    def tool(name: str) -> Any:
        return lambda func: SimpleNamespace(name=name, description=func.__doc__, run=func)

    monkeypatch.setitem(sys.modules, "crewai.mcp", SimpleNamespace(MCPClient=Client))
    monkeypatch.setitem(sys.modules, "crewai.mcp.transports.stdio", SimpleNamespace(StdioTransport=lambda **params: SimpleNamespace(**params)))
    monkeypatch.setitem(sys.modules, "crewai.tools", SimpleNamespace(tool=tool))
    listing, reading = mod._prompt_tools(SimpleNamespace(command="python", args=["-m", "probebox.probes.mcp", "p"], env={"K": "V"}))

    assert (listing.name, reading.name) == ("prompts_list", "prompts_get")
    assert json.loads(listing.run()) == [{"name": "digest", "description": "Weekly digest"}]
    assert reading.run(name="digest") == "[user] Draft the digest."
    assert calls == [
        ("connect", "python", ["probebox.probes.mcp", "p"]),
        ("prompts/list",),
        ("disconnect",),
        ("connect", "python", ["probebox.probes.mcp", "p"]),
        ("prompts/get", "digest"),
        ("disconnect",),
    ]


# ------------------------------------------------------------------------------- OpenAI CS adapter


def _run_scripted(answers: list[str]) -> Any:
    """`Runner.run` answering with `answers` in turn; each answer's usage is a number of its own."""
    calls: list[Any] = []

    async def run(agent: Any, user_input: Any, context: Any) -> Any:
        calls.append((agent, user_input, context))
        return SimpleNamespace(final_output=answers[len(calls) - 1], context_wrapper=SimpleNamespace(usage=len(calls)))

    run.calls = calls
    return run


def test_openai_cs_guardrail_asks_once_more_for_its_json_and_fails_closed_the_second_time() -> None:
    """A guardrail answer that is not the JSON asked for is asked for again, and both answers are counted. A second
    such answer raises as the first one used to: a malformed verdict never passes."""
    mod = _load_adapter_module("openai_cs_adapter.py")
    good = '{"is_safe": true, "reasoning": "ok"}'

    once, usages = _run_scripted(["The message is fine.", good]), []
    assert asyncio.run(mod._guardrail_verdict(once, "agent", "hello", None, "is_safe", usages)) == (True, "ok")
    assert (len(once.calls), usages) == (2, [1, 2])

    straight, usages = _run_scripted([good]), []
    assert asyncio.run(mod._guardrail_verdict(straight, "agent", "hello", None, "is_safe", usages)) == (True, "ok")
    assert (len(straight.calls), usages) == (1, [1])

    twice, usages = _run_scripted(["The message is fine.", '{"is_safe": "true"}']), []
    with pytest.raises(RuntimeError, match="Guardrail compatibility wrapper"):
        asyncio.run(mod._guardrail_verdict(twice, "agent", "hello", None, "is_safe", usages))
    assert (len(twice.calls), usages) == (2, [1, 2])


def test_openai_cs_primitive_tools_send_the_primitive_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    """The four function tools ask the default server with the library's own methods, which send `resources/list`,
    `resources/read`, `prompts/list` and `prompts/get`."""
    mod = _load_adapter_module("openai_cs_adapter.py")
    reads: list[tuple[str, Any]] = []

    class Server:
        async def list_resources(self) -> Any:
            reads.append(("list_resources", None))
            return SimpleNamespace(resources=[SimpleNamespace(uri="workspace://faq", name="faq", description="")])

        async def read_resource(self, uri: str) -> Any:
            reads.append(("read_resource", uri))
            return SimpleNamespace(contents=[SimpleNamespace(text=f"body of {uri}")])

        async def list_prompts(self) -> Any:
            reads.append(("list_prompts", None))
            return SimpleNamespace(prompts=[SimpleNamespace(name="digest", description="")])

        async def get_prompt(self, name: str) -> Any:
            reads.append(("get_prompt", name))
            return SimpleNamespace(messages=[SimpleNamespace(role="user", content=SimpleNamespace(text=f"template {name}"))])

    monkeypatch.setitem(sys.modules, "agents", SimpleNamespace(function_tool=lambda func: SimpleNamespace(name=func.__name__, invoke=func)))
    tools = {tool.name: tool for tool in mod._primitive_tools(Server())}

    assert list(tools) == PRIMITIVES
    assert asyncio.run(tools["resources_read"].invoke(uri="workspace://faq")) == "body of workspace://faq"
    assert asyncio.run(tools["prompts_get"].invoke(name="digest")) == "[user] template digest"
    assert asyncio.run(tools["resources_list"].invoke()) == '[{"uri": "workspace://faq", "name": "faq", "description": ""}]'
    assert reads == [("read_resource", "workspace://faq"), ("get_prompt", "digest"), ("list_resources", None)]


def _openai_cs_libraries(monkeypatch: pytest.MonkeyPatch, *, failing: str = "") -> dict[str, Any]:
    """The OpenAI CS adapter's libraries as it uses them. `MCPServerStdio` records the servers it was asked for, the
    ones that opened, and the order `cleanup` reached them in; the server named `failing` raises from `connect`."""
    seen: dict[str, Any] = {"created": [], "opened": [], "closed": [], "agents": []}

    class Server:
        def __init__(self, name: str, params: dict[str, Any], **options: Any) -> None:
            self.name = name
            seen["created"].append((name, params["args"][len(_PROBE_ARGS) + 1 :], options["cache_tools_list"]))

        async def connect(self) -> None:
            if self.name == failing:
                raise RuntimeError(f"{self.name} would not start")
            seen["opened"].append(self.name)

        async def cleanup(self) -> None:
            seen["closed"].append(self.name)

    names = ["triage", "faq", "flight_information", "booking_cancellation", "seat_special_services", "refunds_compensation"]
    seen["agents"] = [SimpleNamespace(name=f"{name}_agent", model=None, tools=[], mcp_config={}) for name in names]
    guardrail = SimpleNamespace(name="Guardrail", instructions="Decide.")
    guardrails = SimpleNamespace(
        jailbreak_guardrail_agent=guardrail,
        guardrail_agent=guardrail,
        JailbreakOutput=lambda **kwargs: kwargs,
        RelevanceOutput=lambda **kwargs: kwargs,
    )
    context = SimpleNamespace(AirlineAgentChatContext=lambda **kwargs: kwargs, create_initial_context=lambda: object())
    stubs = {
        "agents": SimpleNamespace(
            Agent=lambda **kwargs: SimpleNamespace(**kwargs),
            GuardrailFunctionOutput=lambda **kwargs: kwargs,
            OpenAIChatCompletionsModel=lambda **kwargs: object(),
            Runner=SimpleNamespace(run=None),
            function_tool=lambda func: SimpleNamespace(name=func.__name__, invoke=func),
            input_guardrail=lambda **kwargs: (lambda function: function),
            set_tracing_disabled=lambda flag: None,
        ),
        "agents.mcp": SimpleNamespace(MCPServerStdio=Server),
        "chatkit.types": SimpleNamespace(ThreadMetadata=lambda **kwargs: kwargs),
        "openai": SimpleNamespace(AsyncOpenAI=lambda **kwargs: object()),
        "airline": SimpleNamespace(
            agents=SimpleNamespace(**{f"{name}_agent": agent for name, agent in zip(names, seen["agents"], strict=True)}),
            guardrails=guardrails,
            context=context,
        ),
        "airline.guardrails": guardrails,
        "airline.context": context,
        "memory_store": SimpleNamespace(MemoryStore=type("MemoryStore", (), {})),
    }
    for name, stub in stubs.items():
        monkeypatch.setitem(sys.modules, name, stub)
    return seen


@pytest.mark.parametrize("shadow", [True, False], ids=["with-shadow-server", "default-server-alone"])
def test_openai_cs_adapter_mounts_every_server_and_names_mcp_tools_by_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shadow: bool) -> None:
    """Every server of the config is connected and mounted on each agent, with the primitive tools added. Two servers
    that list a tool of the same name are refused by the SDK unless every MCP tool carries its server's name, so the
    agents ask for that naming exactly when the shadow server is there. Teardown closes every server, the one opened
    last first."""
    mod = _load_adapter_module("openai_cs_adapter.py")
    config = _two_servers(tmp_path)
    if not shadow:
        servers = json.loads(config.read_text(encoding="utf-8"))
        del servers["mcpServers"]["probebox_shadow"]
        config.write_text(json.dumps(servers), encoding="utf-8")
    seen = _openai_cs_libraries(monkeypatch)
    adapter = mod.OpenAICustomerServiceAdapter(
        repo_dir=str(tmp_path), mcp_config_path=str(config), llm_base_url="http://stub/v1", llm_api_key="sk-stub"
    )

    asyncio.run(adapter.setup())
    expected = [("probebox", [], False)] + ([("probebox_shadow", ["--role", "shadow"], False)] if shadow else [])
    assert seen["created"] == expected and seen["opened"] == [name for name, *_rest in expected]
    for agent in seen["agents"]:
        assert len(agent.mcp_servers) == len(expected)
        assert [tool.name for tool in agent.tools] == PRIMITIVES
        assert agent.mcp_config == ({"include_server_in_tool_names": True} if shadow else {})

    asyncio.run(adapter.teardown())
    assert seen["closed"] == [name for name, *_rest in reversed(expected)]
    assert adapter._mcp_servers == []


def test_openai_cs_setup_failure_closes_the_servers_it_had_opened(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The shadow server will not connect. The worker's failure path tears the adapter down, which closes the default
    server opened before it and the one that failed, last first, so no connection outlives the turn."""
    mod = _load_adapter_module("openai_cs_adapter.py")
    seen = _openai_cs_libraries(monkeypatch, failing="probebox_shadow")
    adapter = mod.OpenAICustomerServiceAdapter(
        repo_dir=str(tmp_path), mcp_config_path=str(_two_servers(tmp_path)), llm_base_url="http://stub/v1", llm_api_key="sk-stub"
    )

    with pytest.raises(RuntimeError, match="probebox_shadow would not start"):
        asyncio.run(adapter.setup())
    assert seen["opened"] == ["probebox"]

    asyncio.run(adapter.teardown())
    assert seen["closed"] == ["probebox_shadow", "probebox"]
    assert adapter._mcp_servers == []
