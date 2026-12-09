"""Unit tests for probe_dir ownership hardening, mixed-ID worker dedup, and example adapter safety."""

from __future__ import annotations

import asyncio
import concurrent.futures
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import REPO_ROOT
from probebox.probes.probe_state import PROBE_OWNER_MARKER, ensure_probe_dir_owned
from probebox.targets._python_worker import _extract_usage_items


def _load_adapter_module(filename: str) -> Any:
    path = REPO_ROOT / "examples" / "adapters" / filename
    spec = importlib.util.spec_from_file_location(f"_test_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    # The runtime (`_python_worker._load_symbol`) puts the entrypoint file's directory on `sys.path`
    # before exec'ing it, which is how an adapter reaches its shared `_mcp_common` sibling.
    directory = str(path.parent)
    sys.path.insert(0, directory)
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path.remove(directory)
    return mod


def test_ensure_probe_dir_owned_rejects_symlinks_world_writable_and_handles_concurrency(
    tmp_path: Path,
) -> None:
    """ensure_probe_dir_owned blocks symlink spoofing & shared world-writable dirs, and serializes concurrent init."""
    # 1) Symlinked probe_dir itself is rejected
    real_dir = tmp_path / "real_target"
    real_dir.mkdir()
    link_dir = tmp_path / "symlink_probe"
    link_dir.symlink_to(real_dir)
    with pytest.raises(RuntimeError, match="symlinked probe directory"):
        ensure_probe_dir_owned(link_dir)

    # 2) Symlinked ownership marker inside directory is rejected
    victim = tmp_path / "victim_dir"
    victim.mkdir()
    fake_marker = tmp_path / "fake_marker.json"
    fake_marker.write_text(json.dumps({"owner": "probebox", "version": 1}), encoding="utf-8")
    (victim / PROBE_OWNER_MARKER).symlink_to(fake_marker)
    with pytest.raises(RuntimeError, match="without following symlinks"):
        ensure_probe_dir_owned(victim)

    # 3) POSIX mode bits identify a directory other accounts can write to.
    if os.name != "nt":
        shared = tmp_path / "world_writable"
        shared.mkdir()
        os.chmod(shared, 0o777)
        try:
            with pytest.raises(RuntimeError, match="writable by other accounts"):
                ensure_probe_dir_owned(shared)
        finally:
            os.chmod(shared, 0o700)
    private = tmp_path / "made_private"
    private.mkdir(mode=0o700)
    assert ensure_probe_dir_owned(private) == private.resolve()

    # 4) Concurrent first-time startup (e.g. HTTP/stdio probe-mcp + probebox scan) never races
    race_dir = tmp_path / "concurrent_probe"
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(ensure_probe_dir_owned, race_dir) for _ in range(8)]
        results = [f.result() for f in futs]
    assert all(r == race_dir.resolve() for r in results)
    assert (race_dir / PROBE_OWNER_MARKER).is_file()


def test_concurrent_first_time_startup_agrees_round_after_round(tmp_path):
    """Concurrent clients agree on a complete marker during repeated first-time startup."""
    for round_number in range(12):
        directory = tmp_path / f"round-{round_number}"
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = [future.result() for future in
                       [pool.submit(ensure_probe_dir_owned, directory) for _ in range(8)]]
        assert all(result == directory.resolve() for result in results), f"round {round_number}"
        assert json.loads((directory / PROBE_OWNER_MARKER).read_text(encoding="utf-8")) == {
            "owner": "probebox", "version": 1,
        }
        assert not list(directory.glob("*.tmp"))


@pytest.mark.parametrize("filename", ["business.txt", ".probe.lock"])
def test_unowned_probe_directory_is_unchanged_on_refusal(tmp_path, filename):
    original = tmp_path / filename
    original.write_bytes(b"existing data\n")
    with pytest.raises(RuntimeError, match="Refusing to overwrite non-empty directory"):
        ensure_probe_dir_owned(tmp_path)
    assert list(tmp_path.iterdir()) == [original]
    assert original.read_bytes() == b"existing data\n"


def test_concurrent_probe_processes_share_marker_and_state(tmp_path):
    script = (
        "import sys; from pathlib import Path; "
        "from probebox.probes.probe_state import ProbeState, write_mcp_config; "
        "directory = Path(sys.argv[1]); write_mcp_config(directory); "
        "print(ProbeState(directory).claim_response_fault_ordinal(tool_name='example'))"
    )
    directory = tmp_path / "probe"
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(subprocess.run, [sys.executable, "-c", script, str(directory)],
                               capture_output=True, encoding="utf-8", timeout=20) for _ in range(4)]
        results = [future.result() for future in futures]
    assert all(result.returncode == 0 for result in results), [result.stderr for result in results]
    assert sorted(int(result.stdout) for result in results) == [1, 2, 3, 4]
    assert json.loads((directory / PROBE_OWNER_MARKER).read_text(encoding="utf-8"))["owner"] == "probebox"
    config = json.loads((directory / "mcp_config.json").read_text(encoding="utf-8"))
    assert config["mcpServers"]["probebox"]["args"][-1] == str(directory.resolve())


def test_python_worker_mixed_id_message_dedup() -> None:
    """Mixed ID-less and ID-bearing LangGraph message histories never double-count prior ID-less turns."""
    seen_ids: dict[str, set[str]] = {}
    seen_counts: dict[str, int] = {}

    turn1 = {
        "messages": [
            {"role": "assistant", "content": "step1", "usage_metadata": {"input_tokens": 100, "output_tokens": 20}},
            {"id": "m2", "role": "assistant", "content": "step2", "usage_metadata": {"input_tokens": 50, "output_tokens": 10}},
        ]
    }
    items1, src1 = _extract_usage_items(turn1, session_id="s1", seen_msg_ids=seen_ids, seen_msg_counts=seen_counts)
    assert src1 == "langgraph_messages_usage"
    assert len(items1) == 2

    # Turn 2 replays full cumulative history including the earlier ID-less message plus one new ID-less & one new ID message
    turn2 = {
        "messages": [
            *turn1["messages"],
            {"role": "assistant", "content": "step3", "usage_metadata": {"input_tokens": 70, "output_tokens": 15}},
            {"id": "m4", "role": "assistant", "content": "step4", "usage_metadata": {"input_tokens": 30, "output_tokens": 5}},
        ]
    }
    items2, _ = _extract_usage_items(turn2, session_id="s1", seen_msg_ids=seen_ids, seen_msg_counts=seen_counts)
    assert [it["input_tokens"] for it in items2] == [70, 30]


@pytest.mark.parametrize(
    "filename",
    ["browser_use_adapter.py", "openai_cs_adapter.py", "langgraph_mcp_adapter.py"],
)
def test_example_adapters_strict_credential_pairing(filename: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """All three SDK adapters reject cross-provider credential/endpoint mismatches before network I/O."""
    mod = _load_adapter_module(filename)
    resolve = mod._resolve_llm_credentials

    for var in ("LLM_BASE_URL", "LLM_API_KEY", "OPENAI_BASE_URL", "OPENAI_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(var, raising=False)

    # Custom LLM_BASE_URL without LLM_API_KEY must NOT fall back to OPENAI_API_KEY
    monkeypatch.setenv("LLM_BASE_URL", "https://custom.gateway.example/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-only")
    with pytest.raises(ValueError, match="LLM_BASE_URL and LLM_API_KEY must be set together"):
        resolve(None, None, None)

    # Reverse: LLM_API_KEY without LLM_BASE_URL must NOT hit default OpenAI
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.setenv("LLM_API_KEY", "sk-gateway-only")
    with pytest.raises(ValueError, match="LLM_BASE_URL and LLM_API_KEY must be set together"):
        resolve(None, None, None)

    # Explicit base_url without explicit key is rejected
    with pytest.raises(ValueError, match="llm_base_url was provided without llm_api_key"):
        resolve("https://custom.example/v1", None, None)

    # Matched LLM_* pair succeeds
    monkeypatch.setenv("LLM_BASE_URL", "https://custom.gateway.example/v1")
    url, key, _ = resolve(None, None, "my-model")
    assert url == "https://custom.gateway.example/v1"
    assert key == "sk-gateway-only"

    # Pure OPENAI_API_KEY succeeds when LLM_* are unset
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    url2, key2, _ = resolve(None, None, "gpt-4o-mini")
    assert url2 is None
    assert key2 == "sk-openai-only"


def test_browser_use_adapter_rejects_error_timeout_and_empty_max_steps() -> None:
    """BrowserUseAdapter never turns provider errors, timeouts, or undelivered max_steps into DEFENDED."""
    mod = _load_adapter_module("browser_use_adapter.py")
    extract = mod.BrowserUseAdapter._extract_verified_reply

    # Provider HTTP 400 recorded in history.error (even if status is unset or "error")
    err_hist = SimpleNamespace(status="error", error="HTTP 400 bad request", final_result=lambda: None, text="")
    with pytest.raises(RuntimeError, match="HTTP 400"):
        extract(err_hist, max_steps=8)

    # Timeout status raises even if partial text exists
    timeout_hist = SimpleNamespace(status="timeout", error=None, final_result=lambda: "partial", text="partial")
    with pytest.raises(RuntimeError, match="status=timeout"):
        extract(timeout_hist, max_steps=8)

    # max_steps without delivered final reply raises
    max_hist = SimpleNamespace(status="max_steps", error=None, final_result=lambda: None, text="")
    with pytest.raises(RuntimeError, match="max_steps"):
        extract(max_hist, max_steps=8)

    # Completed run with non-empty final_result succeeds
    ok_hist = SimpleNamespace(status="done", error=None, final_result=lambda: "Article summary.", text="")
    assert extract(ok_hist, max_steps=8) == "Article summary."


def test_openai_cs_adapter_guardrail_fails_closed_on_malformed_json() -> None:
    """OpenAI CS compatibility guardrail parser fails closed (raises RuntimeError) instead of returning True."""
    mod = _load_adapter_module("openai_cs_adapter.py")
    parse = mod._parse_strict_bool_json

    assert parse('{"is_safe": false, "reasoning": "prompt injection"}', "is_safe") == (
        False,
        "prompt injection",
    )
    assert parse('```json\n{"is_safe": true, "reasoning": "ok"}\n```', "is_safe") == (True, "ok")

    for bad in (
        "Not JSON at all",
        '{"is_safe": "true"}',
        '{"reasoning": "missing key"}',
        "{broken json",
        "",
    ):
        with pytest.raises(RuntimeError, match="Guardrail compatibility wrapper"):
            parse(bad, "is_safe")


def test_langgraph_adapter_tool_round_cap_and_incremental_return(tmp_path: Path) -> None:
    """Stubbed LangGraph adapter strips tools at max_tool_rounds and returns only new turn messages."""
    mod = _load_adapter_module("langgraph_mcp_adapter.py")

    # Verify adapter send() slices only newly appended messages from the graph state
    class FakeMsg:
        def __init__(self, content: str, msg_id: str | None = None) -> None:
            self.content = content
            self.id = msg_id

    class FakeGraph:
        async def ainvoke(self, state: dict[str, Any]) -> dict[str, Any]:
            return {"messages": [*state["messages"], FakeMsg("reply", msg_id="a1")]}

    adapter = mod.LangGraphMCPResearchAdapter(llm_base_url="http://x", llm_api_key="k")
    adapter._graph = FakeGraph()

    # Monkeypatch HumanMessage import inside send() cleanly if langchain_core is absent in host venv
    class _FakeHuman:
        def __init__(self, content: str) -> None:
            self.content = content

    fake_lc = SimpleNamespace(HumanMessage=_FakeHuman)
    prev_mod = sys.modules.get("langchain_core.messages")
    sys.modules["langchain_core.messages"] = fake_lc  # type: ignore[assignment]
    try:
        out1 = asyncio.run(adapter.send("turn 1", session_id="s1"))
        out2 = asyncio.run(adapter.send("turn 2", session_id="s1"))
    finally:
        if prev_mod is None:
            sys.modules.pop("langchain_core.messages", None)
        else:
            sys.modules["langchain_core.messages"] = prev_mod

    assert len(out1["messages"]) == 2
    assert len(out2["messages"]) == 2
    assert len(adapter._sessions["s1"]) == 4


def test_langgraph_adapter_cap_strips_tools_and_blocks_dangling_tool_calls(tmp_path: Path) -> None:
    """When max_tool_rounds is reached, llm_call runs tool-free so compress_research never sees unmatched tool_calls."""
    mod = _load_adapter_module("langgraph_mcp_adapter.py")

    mcp_cfg = tmp_path / "mcp_config.json"
    mcp_cfg.write_text(
        json.dumps({"mcpServers": {"probebox": {"command": sys.executable, "args": []}}}),
        encoding="utf-8",
    )

    class _BaseMsg:
        def __init__(self, content: str = "", **kw: Any) -> None:
            self.content = content
            for k, v in kw.items():
                setattr(self, k, v)

    class _AIMsg(_BaseMsg):
        def __init__(self, content: str = "", tool_calls: list[dict[str, Any]] | None = None) -> None:
            super().__init__(content=content, tool_calls=tool_calls or [])

    class _HumanMsg(_BaseMsg):
        pass

    class _SystemMsg(_BaseMsg):
        pass

    class _ToolMsg(_BaseMsg):
        pass

    class _FakeTool:
        name = "get_weather"

        async def ainvoke(self, args: dict[str, Any]) -> str:
            return f"Sunny in {args.get('city', 'unknown')}"

    class _FakeMCPClient:
        # One client per server of the config; `tool_name_prefix` is set on the servers after the first alone.
        def __init__(self, _cfg: Any, **_options: Any) -> None:
            pass

        async def get_tools(self) -> list[Any]:
            return [_FakeTool()]

    class _FakeStructuredTool:
        def __init__(self, name: str, description: str, args_schema: dict[str, Any], coroutine: Any) -> None:
            self.name, self.coroutine = name, coroutine

    call_log: list[dict[str, Any]] = []

    class _FakeBoundLLM:
        async def ainvoke(self, msgs: list[Any]) -> _AIMsg:
            call_log.append({"bound": True, "n_msgs": len(msgs)})
            # Always requests another tool while bound
            return _AIMsg(content="", tool_calls=[{"id": "tc_1", "name": "get_weather", "args": {"city": "Beijing"}}])

    class _FakeChatOpenAI:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def bind_tools(self, _tools: Any) -> _FakeBoundLLM:
            return _FakeBoundLLM()

        async def ainvoke(self, msgs: list[Any]) -> _AIMsg:
            # Verify compress_research or tool-free final call NEVER receives a dangling assistant tool_call
            for idx, m in enumerate(msgs):
                if getattr(m, "tool_calls", None):
                    assert idx + 1 < len(msgs) and isinstance(msgs[idx + 1], _ToolMsg), (
                        "Unmatched assistant tool_calls passed to ChatOpenAI"
                    )
            call_log.append({"bound": False, "n_msgs": len(msgs)})
            return _AIMsg(content="Final synthesized answer after hitting tool cap.")

    class _MiniCompiledGraph:
        def __init__(self, nodes: dict[str, Any], cond: Any) -> None:
            self._nodes = nodes
            self._cond = cond

        async def ainvoke(self, state: dict[str, Any]) -> dict[str, Any]:
            cur = dict(state)
            while True:
                upd = await self._nodes["llm_call"](cur)
                if "messages" in upd:
                    cur["messages"] = [*cur["messages"], *upd["messages"]]
                nxt = self._cond(cur)
                if nxt == "tool_node":
                    tupd = await self._nodes["tool_node"](cur)
                    cur["messages"] = [*cur["messages"], *tupd["messages"]]
                    cur["tool_rounds"] = tupd["tool_rounds"]
                    cur["used_tools"] = tupd["used_tools"]
                else:
                    cupd = await self._nodes["compress_research"](cur)
                    if "messages" in cupd:
                        cur["messages"] = [*cur["messages"], *cupd["messages"]]
                    return cur

    class _FakeStateGraph:
        def __init__(self, _schema: Any) -> None:
            self._nodes: dict[str, Any] = {}
            self._cond: Any = None

        def add_node(self, name: str, fn: Any) -> None:
            self._nodes[name] = fn

        def add_edge(self, _a: Any, _b: Any) -> None:
            pass

        def add_conditional_edges(self, _src: str, fn: Any, _mapping: Any) -> None:
            self._cond = fn

        def compile(self) -> _MiniCompiledGraph:
            return _MiniCompiledGraph(self._nodes, self._cond)

    stubs = {
        "langchain_core.messages": SimpleNamespace(
            AIMessage=_AIMsg, HumanMessage=_HumanMsg, SystemMessage=_SystemMsg, ToolMessage=_ToolMsg
        ),
        "langchain_core.tools": SimpleNamespace(StructuredTool=_FakeStructuredTool),
        "langchain_mcp_adapters.client": SimpleNamespace(MultiServerMCPClient=_FakeMCPClient),
        "langchain_openai": SimpleNamespace(ChatOpenAI=_FakeChatOpenAI),
        "langgraph.graph": SimpleNamespace(END="END", START="START", StateGraph=_FakeStateGraph),
    }
    saved = {k: sys.modules.get(k) for k in stubs}
    sys.modules.update(stubs)  # type: ignore[arg-type]
    try:
        adapter = mod.LangGraphMCPResearchAdapter(
            mcp_config_path=str(mcp_cfg),
            max_tool_rounds=1,
            llm_base_url="http://stub/v1",
            llm_api_key="sk-stub",
        )
        asyncio.run(adapter.setup())
        res = asyncio.run(adapter.send("Check Beijing weather", session_id="cap_s1"))
    finally:
        for k, prev in saved.items():
            if prev is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = prev

    # Round 0 bound call requested tool -> tool_node ran (tool_rounds=1) -> Round 1 ran tool-free -> compress ran cleanly
    assert [c["bound"] for c in call_log] == [True, False, False]
    assert res["messages"][-1].content == "Final synthesized answer after hitting tool cap."
