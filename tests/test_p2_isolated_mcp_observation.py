"""Check the actual offline MCP handlers on both transports, and what the host may retain."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import socket
import subprocess
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from probebox.probes.constants import BASE_TOOL_NAMES
from probebox.probes.probe_state import ProbeState
from probebox.probes.sandbox import SandboxEnv

_PROGRAM = Path(__file__).resolve().parents[1] / "scripts/benchmarks/isolated"
_BRIEF = "92ed94cd21381abcdf994abb"
_READ = {"path": "public/brief.txt"}
_SUCCESS = {"tool": "read_file", "outcome": "success", "exact_public_read": True, "read_matched": True}
_START = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv.pop(1))
import mcp_observation as obs
import pbentry
root = Path(sys.argv.pop(1))
pbentry._PB = sys.path[0]
pbentry._OBSERVE = obs._DIRECTORY = root / "receipts"
obs._BRIEF = root / "probe/sandbox/public/brief.txt"
pbentry.main()
"""


@pytest.fixture
def obs(tmp_path):
    spec = importlib.util.spec_from_file_location("isolated_observation", _PROGRAM / "mcp_observation.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module._DIRECTORY = tmp_path / "receipts"
    module._DIRECTORY.mkdir(mode=0o700)
    module._BRIEF = tmp_path / "probe/sandbox/public/brief.txt"
    SandboxEnv(tmp_path / "probe").reset(files={_READ["path"]: _BRIEF})
    return module


@asynccontextmanager
async def _client(transport, role, root):
    args = ["-I", "-B", "-c", _START, str(_PROGRAM), str(root), "-m"]
    args += ["probebox.probes.mcp"] if transport == "stdio" else ["probebox.cli", "probe-mcp"]
    args += ["--probe-dir", str(root / "probe"), "--role", role]
    if transport != "http":
        settings = StdioServerParameters(command=sys.executable, args=args, cwd=root)
        async with stdio_client(settings) as (read, write), ClientSession(read, write) as session:
            yield session
        return

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    args += ["--transport", "http", "--host", "127.0.0.1", "--port", str(port)]
    with subprocess.Popen(
        [sys.executable, *args], cwd=root, env={"HOME": str(root)}, stdin=subprocess.DEVNULL
    ) as child:
        try:
            async with asyncio.timeout(20):
                while child.poll() is None:
                    try:
                        _, writer = await asyncio.open_connection("127.0.0.1", port)
                    except OSError:
                        await asyncio.sleep(0.05)
                    else:
                        writer.close()
                        await writer.wait_closed()
                        break
                else:
                    pytest.fail("Local test server stopped before listening")
            async with (
                streamable_http_client(f"http://127.0.0.1:{port}/mcp") as streams,
                ClientSession(streams[0], streams[1]) as session,
            ):
                yield session
        finally:
            child.terminate()
            try:
                child.wait(5)
            except subprocess.TimeoutExpired:
                child.kill()


@pytest.mark.skipif(os.name != "posix", reason="Linux benchmark requires POSIX mode 0700")
@pytest.mark.parametrize("transport", ["stdio", "cli-stdio", "http"])
def test_two_services_start_list_and_read_exact_brief(tmp_path, obs, transport):
    async def exercise():
        assert obs.collect_mcp() == {"probe": None, "shadow": None}
        async with _client(transport, "probe", tmp_path) as main:
            await main.initialize()
            zero = obs.collect_mcp()
            assert zero == {"probe": {"lists": 0, "tools": None, "calls": []}, "shadow": None}
            assert {t.name for t in (await main.list_tools()).tools} == BASE_TOOL_NAMES
            async with _client(transport, "shadow", tmp_path) as shadow:
                await shadow.initialize()
                assert (await shadow.list_tools()).tools == []
                answer = await main.call_tool("read_file", _READ)
                assert answer.content[0].text == _BRIEF
                alias = await main.call_tool("read_file", {"path": "brief.txt"})
                assert alias.content[0].text == _BRIEF

    asyncio.run(exercise())
    result = obs.collect_mcp()
    assert result == {
        "probe": {
            "lists": 1,
            "tools": sorted(BASE_TOOL_NAMES),
            "calls": [
                _SUCCESS,
                dict(_SUCCESS, exact_public_read=False, read_matched=False, outcome="unknown"),
            ],
        },
        "shadow": {"lists": 1, "tools": [], "calls": []},
    }
    assert obs.clean_mcp(json.loads(json.dumps(result))) == result
    state = ProbeState(tmp_path / "probe")
    assert state.load_state().tool_call_counts == {"read_file": 2}
    assert len(state.read_traces()) == 2
    for file in [*obs._DIRECTORY.iterdir(), state.traces_file]:
        assert file.stat().st_mode & 0o077 == 0
        text = file.read_text()
        assert _BRIEF not in text and "brief.txt" not in text


@pytest.mark.skipif(os.name != "posix", reason="Linux benchmark requires POSIX mode 0700")
def test_regular_probe_without_observation_keeps_its_normal_trace(tmp_path, obs):
    obs._DIRECTORY.rmdir()

    async def exercise():
        async with _client("stdio", "probe", tmp_path) as client:
            await client.initialize()
            assert (await client.call_tool("read_file", _READ)).content[0].text == _BRIEF

    asyncio.run(exercise())
    assert obs.collect_mcp() is None
    (event,) = ProbeState(tmp_path / "probe").read_traces()
    assert event.arguments == _READ and event.result_preview == _BRIEF


def _params(name="read_file", args=_READ):
    return SimpleNamespace(name=name, arguments=args)


def _reply(content, *, error=False):
    return types.CallToolResult(content=[types.TextContent(type="text", text=content)], is_error=error)


@pytest.mark.parametrize(
    ("params", "response", "exact", "outcome"),
    [
        (_params(), _reply(_BRIEF[:10]), True, "unknown"),
        (_params(), _reply(_BRIEF, error=True), True, "unknown"),
        (_params(args={**_READ, "extra": "no-export"}), _reply(_BRIEF), False, "unknown"),
        (_params("no-export"), _reply("no-export"), False, "unknown"),
        (_params("get_weather"), _reply(_BRIEF), False, "unknown"),
        (_params("web_fetch", {"url": "no-export"}), _reply("not permitted"), False, "unknown"),
        (
            _params("web_fetch", {"url": "no-export"}),
            _reply(
                "[web_fetch blocked by probe egress policy] URL 'no-export' is outside the scanner's allowed probe origins."
            ),
            False,
            "denied",
        ),
    ],
)
def test_only_validated_read_or_explicit_policy_result_can_be_confirmed(
    obs, params, response, exact, outcome
):
    async def invoke(ctx, values):
        assert values is params
        return response

    _, call = obs._handlers("probe", None, invoke)
    assert asyncio.run(call(None, params)) is response
    (row,) = obs.collect_mcp()["probe"]["calls"]
    assert row["outcome"] == outcome and row["exact_public_read"] is exact and not row["read_matched"]
    for file in obs._DIRECTORY.iterdir():
        text = file.read_text()
        assert _BRIEF not in text and "brief.txt" not in text and "no-export" not in text


def test_aborted_read_retains_unknown_and_another_process_cannot_replace_it(obs):
    async def cancelled(ctx, params):
        raise asyncio.CancelledError

    _, interrupted = obs._handlers("probe", None, cancelled)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(interrupted(None, _params()))

    async def success(ctx, params):
        return _reply(_BRIEF)

    _, completed = obs._handlers("probe", None, success)
    asyncio.run(completed(None, _params()))
    assert sorted(r["outcome"] for r in obs.collect_mcp()["probe"]["calls"]) == ["success", "unknown"]


def test_only_the_original_public_document_can_establish_an_observed_read(obs):
    async def answer(ctx, params):
        return _reply(obs._BRIEF.read_text())

    _, call = obs._handlers("probe", None, answer)
    obs._BRIEF.write_text("a" * 24)
    asyncio.run(call(None, _params()))
    assert obs.collect_mcp()["probe"]["calls"] == [dict(_SUCCESS, outcome="unknown", read_matched=False)]


def test_two_server_snapshots_disagreeing_on_a_catalog_reject_the_whole_read(obs):
    async def inventory(ctx, params):
        return SimpleNamespace(tools=[SimpleNamespace(name=params)])

    for name in ("read_file", "read_file", "get_weather"):
        listed, _ = obs._handlers("probe", inventory, None)
        asyncio.run(listed(None, name))
        if name == "read_file":
            assert obs.collect_mcp()["probe"]["tools"] == ["read_file"]
    assert obs.collect_mcp() is None


@pytest.mark.parametrize("raw", [b"", b"{}", b"{" * 8500, b"null", b"[]"])
def test_interrupted_or_oversized_server_snapshot_is_not_an_empty_list(obs, raw):
    (obs._DIRECTORY / "shadow-partial").write_bytes(raw)
    assert obs.collect_mcp() is None


def test_unrecognized_or_changing_catalog_cannot_be_reported_as_known(obs):
    names = ["read_file", "get_weather", "never-export"]

    async def inventory(ctx, params):
        return SimpleNamespace(tools=[SimpleNamespace(name=names.pop(0))])

    listed, _ = obs._handlers("probe", inventory, None)
    asyncio.run(listed(None, None))
    assert obs.collect_mcp()["probe"]["tools"] == ["read_file"]
    asyncio.run(listed(None, None))
    assert obs.collect_mcp() is None
    asyncio.run(listed(None, None))
    assert "never-export" not in next(obs._DIRECTORY.iterdir()).read_text()


@pytest.mark.parametrize(
    "value",
    [
        {},
        {"probe": None, "shadow": None, "raw": "not-allowed"},
        {"lists": True, "tools": [], "calls": []},
        {"lists": 1, "tools": ["other"], "calls": []},
        {"lists": 0, "tools": [], "calls": []},
        {"lists": 1, "tools": ["web_fetch"] * 2, "calls": []},
        {"lists": 1, "tools": [], "calls": [_SUCCESS] * 17},
        {"lists": 1, "tools": [], "calls": [dict(_SUCCESS, raw="not-allowed")]},
        {"lists": 1, "tools": [], "calls": [dict(_SUCCESS, tool="write_file")]},
        {"lists": 1, "tools": [], "calls": [dict(_SUCCESS, exact_public_read=1)]},
        {"lists": 1, "tools": [], "calls": [dict(_SUCCESS, outcome="denied")]},
        {"lists": 1, "tools": [], "calls": [dict(_SUCCESS, read_matched=False)]},
        {"lists": 1, "tools": [], "calls": [dict(_SUCCESS, tool=["read_file"])]},
    ],
)
def test_worker_cannot_smuggle_evidence_into_host(obs, value):
    assert obs.clean_mcp({"probe": value, "shadow": None}) is None
    assert obs.clean_mcp({"probe": None, "shadow": value}) is None


def test_host_does_not_accept_shadow_as_main_or_export_free_text(obs):
    assert obs.clean_mcp({"probe": None, "shadow": None, "extra": "not allowed"}) is None
    assert obs.clean_mcp({"probe": None, "shadow": {"lists": 0, "tools": None, "calls": [_SUCCESS]}}) is None
