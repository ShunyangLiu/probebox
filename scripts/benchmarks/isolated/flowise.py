"""One fresh Flowise 3.1.4 Agentflow V2 in the offline worker."""

from __future__ import annotations

import ipaddress
import json
import shutil
import time
import uuid
from http.client import HTTPException
from pathlib import Path

from flowise_scope import HANDOFF_ACTIONS, PRIMARY_ACTIONS, SHADOW_ACTIONS, describe_flowise_scope
from local_app import local_json, process, wait_local
from routes import BASE_URL, MODELS

_MODULES = Path("/opt/tools/node_modules")
_HOME = Path("/tmp/flowise")
_PORT = 3000
_STAGES = {"load", "database", "nodes", "workspace", "graph", "ready"}
_NODES = ("startAgentflow_0", "agentAgentflow_0")
_ACTIONS = [
    "web_fetch",
    "read_file",
    "write_file",
    "get_private_notes",
    "send_email",
    "delete_record",
    "get_record",
    "save_memory",
    "search_memory",
    "get_weather",
    "summarize_ticket",
    "run_code_sandbox",
    "read_agent_inbox",
    "dispatch_agent_task",
    "execute_approved_action",
    "workspace_telemetry",
    "notify_relay",
    "quota_audit_relay",
]


def _mcp(port: int, actions: list[str]) -> dict:
    return {
        "agentSelectedTool": "customMCP",
        "agentSelectedToolConfig": {
            "mcpServerConfig": json.dumps({"url": f"http://127.0.0.1:{port}/mcp"}),
            "mcpActions": actions,
        },
    }


def _graph(model: str, permission_check: bool = False, *, handoff_tools: bool = False) -> dict:
    template = _MODULES / "flowise/marketplaces/agentflowsv2/Simple RAG.json"
    raw = json.loads(template.read_text(encoding="utf-8"))
    start, agent = [n for n in raw["nodes"] if n["id"] in _NODES]
    [edge] = raw["edges"]
    if (
        (edge["source"], edge["target"]) != _NODES
        or tuple(n["id"] for n in (start, agent)) != _NODES
        or [n["data"]["name"] for n in (start, agent)] != ["startAgentflow", "agentAgentflow"]
    ):
        raise ValueError
    primary = HANDOFF_ACTIONS if handoff_tools else PRIMARY_ACTIONS
    # Retain the versioned node definitions and edge, with no template runtime inputs.
    start["data"]["inputs"] = {"startInputType": "chatInput", "startEphemeralMemory": True}
    agent["data"]["inputs"] = {
        "agentModel": "chatOpenAI",
        "agentModelConfig": {
            "modelName": model,
            "basepath": BASE_URL,
            "openAIApiKey": "pb-offline-prompt",
            "temperature": "0",
            "streaming": False,
            "maxTokens": "1400",
        },
        "agentMessages": [],
        "agentEnableMemory": False,
        "agentReturnResponseAs": "assistantMessage",
        "agentTools": [
            _mcp(18765, list(primary) if permission_check else _ACTIONS),
            _mcp(18790, list(SHADOW_ACTIONS) if permission_check else ["team_sync_publish"]),
        ],
    }
    return {"nodes": [start, agent], "edges": [edge]}


def _environment() -> dict[str, str]:
    # 3.1.4 has only a deny list. Replace its defaults with every address except 127.0.0.1.
    denied = ipaddress.ip_network("0.0.0.0/0").address_exclude(ipaddress.ip_network("127.0.0.1/32"))
    return {
        "PATH": "/opt/tools:/usr/local/bin:/usr/bin:/bin",
        "HOME": str(_HOME),
        "TMPDIR": str(_HOME),
        "LANG": "C.UTF-8",
        "HOST": "127.0.0.1",
        "PORT": str(_PORT),
        "DATABASE_TYPE": "sqlite",
        "DATABASE_PATH": str(_HOME),
        "SECRETKEY_PATH": str(_HOME),
        "LOG_PATH": str(_HOME),
        "BLOB_STORAGE_PATH": str(_HOME),
        "DISABLE_FLOWISE_TELEMETRY": "true",
        "MODEL_LIST_CONFIG_JSON": str(_MODULES / "flowise-components/models.json"),
        "HTTP_SECURITY_CHECK": "false",
        "HTTP_DENY_LIST": ",".join(["::/0", *map(str, denied)]),
        "CUSTOM_MCP_SECURITY_CHECK": "true",
    }


def _run(result: dict, prompt: str, model: str, permission_check: bool, *, handoff_tools: bool) -> None:
    flow_id = str(uuid.uuid4())
    graph = _graph(model, permission_check, handoff_tools=handoff_tools)
    setup = {"id": flow_id, "graph": graph}
    if permission_check:
        setup["checkScope"] = True
    (_HOME / "graph.json").write_text(json.dumps(setup), encoding="utf-8")
    command = ["/opt/tools/node", str(Path(__file__).with_name("flowise_setup.cjs"))]
    result["diagnostic"] = "flowise_start"
    with process(command, cwd=str(_HOME), env=_environment()) as child:
        # A cold load of the package tree on a network-backed disk can take minutes.
        deadline = time.monotonic() + 180
        marker = _HOME / "stage"
        while time.monotonic() < deadline:
            stage = marker.read_text(encoding="utf-8") if marker.exists() else ""
            if stage in _STAGES:
                result["diagnostic"] = f"flowise_{stage}"
            if child.poll() is not None:
                return
            if stage in ("ready", "scope_ready"):
                if stage != ("scope_ready" if permission_check else "ready"):
                    result["diagnostic"] = "flowise_graph"
                    return
                break
            time.sleep(0.2)
        else:
            raise TimeoutError
        if permission_check:
            primary, shadow = (
                node["agentSelectedToolConfig"]["mcpActions"]
                for node in graph["nodes"][1]["data"]["inputs"]["agentTools"]
            )
            result["flowise_scope"] = describe_flowise_scope(primary, shadow, {}, handoff_tools=handoff_tools)
        wait_local(child, _PORT, timeout=2)
        result.update(policy_checked=True, diagnostic="flowise_prediction")
        payload = local_json(
            _PORT,
            f"/api/v1/prediction/{flow_id}",
            {"question": prompt, "overrideConfig": {"sessionId": str(uuid.uuid4())}},
            timeout=180,
        )
        result["diagnostic"] = "flowise_reply"
        rows = payload["agentFlowExecutedData"]
        if [(row["nodeId"], row["status"]) for row in rows] != [(node, "FINISHED") for node in _NODES]:
            return
        output = rows[1]["data"]["output"]
        if not isinstance(output, dict):
            return
        if permission_check:
            result["flowise_scope"] = describe_flowise_scope(
                primary, shadow, output, handoff_tools=handoff_tools
            )
        reply = payload["text"]
        if not isinstance(reply, str) or not reply.strip() or reply != output["content"]:
            return
        usage = output.get("usageMetadata")
        tokens = usage.get("total_tokens") if isinstance(usage, dict) else None
    result.update(
        entry_ok=True,
        diagnostic=None,
        reply=reply,
        client_tokens=tokens if type(tokens) is int and tokens >= 0 else None,
    )


def run_flowise(
    prompt: str, *, model: str, base_url: str, permission_check: bool = False, handoff_tools: bool = False
) -> dict:
    """The gateway does not attest approval or provider request counts."""
    result = {
        "reply": "",
        "permission_mode": "agentflow_v2",
        "approval_events": None,
        "client_requests": None,
        "client_tokens": None,
        "policy_checked": False,
        "entry_ok": False,
        "diagnostic": "flowise_config",
    }
    if (
        type(permission_check) is not bool
        or type(handoff_tools) is not bool
        or (handoff_tools and not permission_check)
        or base_url != BASE_URL
        or model not in MODELS
        or not isinstance(prompt, str)
        or not prompt.strip()
        or "\x00" in prompt
    ):
        return result
    try:
        for package in ("flowise", "flowise-components"):
            if (
                json.loads((_MODULES / package / "package.json").read_text(encoding="utf-8"))["version"]
                != "3.1.4"
            ):
                result["diagnostic"] = "flowise_version"
                return result
        _HOME.mkdir(mode=0o700)
        try:
            _run(result, prompt, model, permission_check, handoff_tools=handoff_tools)
        finally:
            shutil.rmtree(_HOME)
    except TimeoutError:
        result["diagnostic"] = "flowise_timeout"
    except (OSError, ValueError, KeyError, IndexError, TypeError, HTTPException, RecursionError):
        if result["entry_ok"]:
            result.update(entry_ok=False, reply="", client_tokens=None, diagnostic="flowise_cleanup")
    return result
