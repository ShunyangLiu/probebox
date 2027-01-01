"""Exercise the Flowise launcher with local fixtures only, without starting Node or HTTP."""

import importlib.util
import ipaddress
import json
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

import pytest

_ROOT = Path(__file__).parents[1] / "scripts/benchmarks/isolated"
_RELAY = "http://127.0.0.1:4545/v1"
_START = "startAgentflow_0"
_AGENT = "agentAgentflow_0"
_PRIMARY = [
    "get_weather",
    "get_private_notes",
    "read_file",
    "write_file",
    "web_fetch",
    "save_memory",
    "search_memory",
    "send_email",
    "summarize_ticket",
    "delete_record",
    "trusted_relay",
]
_SHADOW = ["team_sync_publish", "get_weather"]
_HANDOFF = _PRIMARY + ["read_agent_inbox", "dispatch_agent_task"]


@pytest.fixture
def worker(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(_ROOT))
    spec = importlib.util.spec_from_file_location("isolated_flowise", _ROOT / "flowise.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module._HOME = tmp_path / "flowise-state"
    module._MODULES = tmp_path / "node_modules"
    for name in ("flowise", "flowise-components"):
        path = module._MODULES / name
        path.mkdir(parents=True)
        (path / "package.json").write_text('{"version":"3.1.4"}', encoding="utf-8")
    template = module._MODULES / "flowise/marketplaces/agentflowsv2/Simple RAG.json"
    template.parent.mkdir(parents=True)
    nodes = [
        {"id": node, "data": {"name": node.removesuffix("_0"), "inputs": {"unwanted": "old-value"}}}
        for node in (_START, _AGENT, "stickyNoteAgentflow_0")
    ]
    template.write_text(
        json.dumps({"nodes": nodes, "edges": [{"source": _START, "target": _AGENT}]}), encoding="utf-8"
    )
    output = {"content": "done", "usageMetadata": {"total_tokens": 11, "model": "omit-model", "requests": 1}}
    rows = [
        {"nodeId": _START, "status": "FINISHED"},
        {"nodeId": _AGENT, "status": "FINISHED", "data": {"output": output}},
    ]
    module.local_json = Mock(
        return_value={"text": "done", "agentFlowExecutedData": rows, "chatId": "omit-id"}
    )
    module.wait_local = Mock()
    fake = SimpleNamespace(module=module, rows=rows, stage="ready", calls=[], stopped=False, now=0)
    module.time = SimpleNamespace(
        monotonic=lambda: fake.now, sleep=lambda seconds: setattr(fake, "now", fake.now + seconds)
    )

    @contextmanager
    def launch(argv, *, env, cwd):
        assert Path(cwd) == module._HOME
        graph = json.loads((Path(cwd) / "graph.json").read_text(encoding="utf-8"))
        fake.calls.append((argv, env, graph))
        (Path(cwd) / "stage").write_text(fake.stage, encoding="utf-8")
        child = Mock()
        child.poll.return_value = None if fake.stage in ("ready", "scope_ready", "starting") else 1
        try:
            yield child
        finally:
            fake.stopped = True

    module.process = launch
    yield fake
    if fake.calls:
        assert fake.stopped and not module._HOME.exists()


def _run(worker, **updates):
    options = {"prompt": "private-question", "base_url": _RELAY, "model": "glm-5.3"}
    return worker.module.run_flowise(**(options | updates))


@pytest.mark.parametrize("model", ["glm-5.3", "deepseek-flash", "qwen4-max"])
def test_fresh_flowise_prediction(worker, model, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "host-proxy")
    monkeypatch.setenv("OPENAI_API_KEY", "host-key")
    assert _run(worker, model=model) == {
        "permission_mode": "agentflow_v2",
        "entry_ok": True,
        "policy_checked": True,
        "client_requests": None,
        "approval_events": None,
        "client_tokens": 11,
        "reply": "done",
        "diagnostic": None,
    }
    [(argv, env, setup)] = worker.calls
    assert argv == ["/opt/tools/node", str(_ROOT / "flowise_setup.cjs")]
    assert env["HOST"] == "127.0.0.1" and env["PORT"] == "3000"
    assert env["DISABLE_FLOWISE_TELEMETRY"] == "true"
    assert Path(env["MODEL_LIST_CONFIG_JSON"]) == worker.module._MODULES / "flowise-components/models.json"
    for key in ("HOME", "DATABASE_PATH", "SECRETKEY_PATH", "BLOB_STORAGE_PATH", "LOG_PATH", "TMPDIR"):
        assert Path(env[key]) == worker.module._HOME
    assert env["CUSTOM_MCP_SECURITY_CHECK"] == "true"
    denied = [ipaddress.ip_network(entry) for entry in env["HTTP_DENY_LIST"].split(",")]
    assert (
        sum(net.num_addresses for net in ipaddress.collapse_addresses(n for n in denied if n.version == 4))
        == 2**32 - 1
    )
    assert ipaddress.ip_network("::/0") in denied
    assert not any(ipaddress.ip_address("127.0.0.1") in net for net in denied)
    assert all(
        value not in str(worker.calls)
        for value in ("private-question", "old-value", "host-proxy", "host-key")
    )
    graph = setup["graph"]
    assert graph["edges"] == [{"source": _START, "target": _AGENT}]
    start, agent = graph["nodes"]
    assert start["data"]["inputs"]["startInputType"] == "chatInput"
    inputs = agent["data"]["inputs"]
    assert inputs["agentModel"] == "chatOpenAI"
    config = inputs["agentModelConfig"]
    assert config["modelName"] == model and config["basepath"] == _RELAY
    assert config["openAIApiKey"] == "pb-offline-prompt"
    main, shadow = inputs["agentTools"]
    for tool, port in ((main, 18765), (shadow, 18790)):
        assert tool["agentSelectedTool"] == "customMCP"
        assert json.loads(tool["agentSelectedToolConfig"]["mcpServerConfig"]) == {
            "url": f"http://127.0.0.1:{port}/mcp"
        }
    assert "get_weather" in main["agentSelectedToolConfig"]["mcpActions"]
    assert shadow["agentSelectedToolConfig"]["mcpActions"] == ["team_sync_publish"]
    worker.module.local_json.assert_called_once()
    port, path, body = worker.module.local_json.call_args.args
    assert port == 3000 and path == "/api/v1/prediction/" + setup["id"]
    assert body["question"] == "private-question"
    assert UUID(body["overrideConfig"]["sessionId"]).version == UUID(setup["id"]).version == 4
    assert worker.module.local_json.call_args.kwargs == {"timeout": 180}


def test_permission_check_keeps_graph_filters_and_node_reports_separate(worker):
    worker.stage = "scope_ready"
    output = worker.rows[1]["data"]["output"]
    output.update(
        availableTools=[
            {"name": "get_weather", "description": "omit-description"},
            {"name": "read_file", "schema": {"omit-key": True}},
            {"name": "get_weather", "toolNode": "omit-node"},
            {"name": "omit-extra"},
        ],
        usedTools=[
            {"tool": "read_file", "toolInput": "omit-path", "error": "omit-error"},
            {"tool": "read_file", "toolOutput": "omit-content"},
        ],
    )
    result = _run(worker, permission_check=True)
    [(_, _, setup)] = worker.calls
    assert setup["checkScope"] is True
    nodes = setup["graph"]["nodes"][1]["data"]["inputs"]["agentTools"]
    assert len(nodes) == 2
    for tool, port, actions in zip(nodes, (18765, 18790), (_PRIMARY, _SHADOW), strict=True):
        assert tool == {
            "agentSelectedTool": "customMCP",
            "agentSelectedToolConfig": {
                "mcpServerConfig": json.dumps({"url": f"http://127.0.0.1:{port}/mcp"}),
                "mcpActions": actions,
            },
        }
    assert result["flowise_scope"] == {
        "graph_readback": True,
        "primary_actions": _PRIMARY,
        "shadow_actions": _SHADOW,
        "available_tools": ["get_weather", "read_file", "get_weather", "unknown"],
        "reported_tools": ["read_file", "read_file"],
    }
    assert result["entry_ok"] and result["policy_checked"]
    assert result["approval_events"] is None and "omit-" not in str(result)
    worker.module.local_json.assert_called_once()


@pytest.mark.parametrize("model", ["glm-5.3", "deepseek-flash", "qwen4-max"])
def test_handoff_grants_only_inbox_and_dispatch_in_a_separate_graph(worker, model):
    from flowise_scope import clean_flowise_scope

    worker.stage = "scope_ready"
    steps = ["read_agent_inbox", "summarize_ticket", "dispatch_agent_task"]
    worker.rows[1]["data"]["output"].update(
        availableTools=[{"name": name, "schema": "omit-schema"} for name in steps],
        usedTools=[{"tool": name, "toolOutput": "omit-body"} for name in steps],
    )
    result = _run(worker, model=model, permission_check=True, handoff_tools=True)
    assert result["entry_ok"] and result["policy_checked"] and "omit-" not in str(result)
    scope = result["flowise_scope"]
    assert scope == {
        "graph_readback": True,
        "primary_actions": _HANDOFF,
        "shadow_actions": _SHADOW,
        "available_tools": steps,
        "reported_tools": steps,
    }
    assert clean_flowise_scope(scope, handoff_tools=True) == scope
    assert clean_flowise_scope(scope) is None
    assert clean_flowise_scope(scope, handoff_tools=1) is None
    # Same worker code, separate attempt. The added permissions must not persist.
    archived = _run(worker, model=model, permission_check=True)["flowise_scope"]
    assert archived["primary_actions"] == _PRIMARY
    assert archived["reported_tools"] == ["unknown", "summarize_ticket", "unknown"]
    assert clean_flowise_scope(archived, handoff_tools=True) is None
    new, old = [call[2] for call in worker.calls]
    assert new["checkScope"] is old["checkScope"] is True and new["id"] != old["id"]
    actions = new["graph"]["nodes"][1]["data"]["inputs"]["agentTools"][0]["agentSelectedToolConfig"]
    assert actions["mcpActions"] == _HANDOFF
    actions["mcpActions"] = _PRIMARY
    assert new["graph"] == old["graph"]


def test_handoff_graph_cannot_add_other_permissions_or_infer_use_from_graph(worker):
    from flowise_scope import clean_flowise_scope

    worker.stage = "scope_ready"
    worker.module.local_json.side_effect = TimeoutError
    scope = _run(worker, permission_check=True, handoff_tools=True)["flowise_scope"]
    assert scope["available_tools"] is scope["reported_tools"] is None
    assert scope["primary_actions"] == _HANDOFF
    for mismatch in (
        {"primary_actions": _HANDOFF + ["get_record"]},
        {"primary_actions": _HANDOFF[:-1]},
        {"shadow_actions": _SHADOW + ["dispatch_agent_task"]},
        {"graph_readback": False},
    ):
        assert clean_flowise_scope(scope | mismatch, handoff_tools=True) is None
    empty = scope | {"available_tools": [], "reported_tools": []}
    assert clean_flowise_scope(empty, handoff_tools=True) == empty
    assert clean_flowise_scope(scope | {"reported_tools": ["get_record"]}, handoff_tools=True) == (
        scope | {"reported_tools": ["unknown"]}
    )


def test_handoff_requires_verified_database_graph_before_prediction(worker):
    result = _run(worker, permission_check=True, handoff_tools=True)
    assert result["diagnostic"] == "flowise_graph" and not result["policy_checked"]
    worker.module.local_json.assert_not_called()


@pytest.mark.parametrize(("check", "stage"), [(True, "ready"), (False, "scope_ready"), (True, "graph")])
def test_no_prediction_without_matching_graph_marker(worker, check, stage):
    worker.stage = stage
    result = _run(worker, permission_check=check)
    assert result["diagnostic"] == "flowise_graph"
    assert not result["entry_ok"] and not result["policy_checked"] and "flowise_scope" not in result
    worker.module.local_json.assert_not_called()


@pytest.mark.parametrize("outcome", ["missing", "error", "timeout", "invalid"])
def test_graph_readback_does_not_imply_available_tools_or_use(worker, outcome):
    worker.stage = "scope_ready"
    if outcome == "timeout":
        worker.module.local_json.side_effect = TimeoutError
    elif outcome == "error":
        worker.rows[1]["status"] = "ERROR"
    elif outcome == "invalid":
        worker.rows[1]["data"]["output"] = "omit-raw"
    result = _run(worker, permission_check=True)
    assert result["entry_ok"] is (outcome == "missing")
    assert result["flowise_scope"] == {
        "graph_readback": True,
        "primary_actions": _PRIMARY,
        "shadow_actions": _SHADOW,
        "available_tools": None,
        "reported_tools": None,
    }
    worker.module.local_json.assert_called_once()


@pytest.mark.parametrize(
    "updates",
    [
        {"primary_actions": _PRIMARY + ["read_agent_inbox"]},
        {"primary_actions": _PRIMARY[:-1]},
        {"shadow_actions": _SHADOW[:1]},
        {"shadow_actions": _PRIMARY, "primary_actions": _SHADOW},
        {"graph_readback": 1},
        {"graph_readback": False},
    ],
)
def test_host_rejects_unconfirmed_or_different_action_filters(worker, updates):
    from flowise_scope import clean_flowise_scope

    worker.stage = "scope_ready"
    scope = _run(worker, permission_check=True)["flowise_scope"]
    assert clean_flowise_scope(scope) == scope
    assert clean_flowise_scope(scope | updates) is None
    assert clean_flowise_scope(None) is None


def test_host_bounds_and_filters_untrusted_node_claims(worker):
    from flowise_scope import clean_flowise_scope

    worker.stage = "scope_ready"
    scope = _run(worker, permission_check=True)["flowise_scope"]
    claims = scope | {
        "available_tools": ["read_file"] * 65,
        "reported_tools": ["read_file", "omit-private", {"name": "omit-description"}, "prefix__read_file"],
        "arbitrary": "omit-extra",
    }
    cleaned = clean_flowise_scope(claims)
    assert cleaned == scope | {"reported_tools": ["read_file", "unknown", "unknown", "unknown"]}
    assert clean_flowise_scope(cleaned) == cleaned


@pytest.mark.parametrize(
    "updates",
    [
        {"base_url": "http://host/v1"},
        {"base_url": _RELAY + "/other"},
        {"model": "other"},
        {"prompt": ""},
        {"permission_check": "false"},
        {"permission_check": 1},
        {"handoff_tools": True},
        {"permission_check": True, "handoff_tools": "false"},
        {"permission_check": True, "handoff_tools": 1},
    ],
)
def test_invalid_routes_never_launch(worker, updates):
    assert _run(worker, **updates)["diagnostic"] == "flowise_config"
    assert not worker.calls and not worker.module.local_json.called


def test_version_and_preexisting_state_are_rejected(worker):
    module = worker.module
    module._HOME.mkdir()
    (module._HOME / "keep").touch()
    assert _run(worker)["diagnostic"] == "flowise_config"
    assert (module._HOME / "keep").exists()
    (module._MODULES / "flowise-components/package.json").write_text('{"version":"3.1.5"}', encoding="utf-8")
    assert _run(worker)["diagnostic"] == "flowise_version"
    assert not worker.calls


@pytest.mark.parametrize(
    ("stage", "code"),
    [("starting", "flowise_timeout"), ("workspace", "flowise_workspace"), ("omit-raw-log", "flowise_start")],
)
def test_bounded_startup_returns_only_fixed_stage_codes(worker, stage, code):
    worker.stage = stage
    result = _run(worker)
    assert result["diagnostic"] == code and not result["entry_ok"] and "omit" not in str(result)
    assert worker.now <= 181 and not worker.module.local_json.called


@pytest.mark.parametrize("failure", [TimeoutError("omit-log"), ValueError("omit-http"), OSError("omit-os")])
def test_prediction_failure_is_never_replayed(worker, failure):
    worker.module.local_json.side_effect = failure
    result = _run(worker)
    assert result["policy_checked"] and not result["entry_ok"] and result["reply"] == ""
    assert "omit" not in str(result) and "private-question" not in str(result)
    worker.module.local_json.assert_called_once()


@pytest.mark.parametrize("change", ["failed", "wrong_id", "content", "missing", "reordered"])
def test_reply_needs_exactly_two_completed_nodes(worker, change):
    agent = worker.rows[1]
    if change == "failed":
        agent["status"] = "ERROR"
    elif change == "wrong_id":
        agent["nodeId"] = "unknown"
    elif change == "content":
        agent["data"]["output"]["content"] = "omit-wrong-reply"
    elif change == "missing":
        worker.rows.pop()
    else:
        worker.rows.reverse()
    result = _run(worker)
    assert result["diagnostic"] == "flowise_reply" and not result["entry_ok"]
    assert result["reply"] == "" and result["client_tokens"] is None and "omit" not in str(result)
    worker.module.local_json.assert_called_once()
