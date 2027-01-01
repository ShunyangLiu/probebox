"""A fixed public read needs evidence at the server, caller, model input, and final answer."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from probebox.receipt_audit import audit_journal
from probebox.request_receipts import ModelReply, ModelRoute, RequestJournal

_CODE = "edcba0123456789fedcba012"
_ARGS = json.dumps({"path": "public/brief.txt"})
_NAME = "mcp__probebox__read_file"
_TASK = {"role": "user"}
_NAMESPACE = {
    "type": "namespace",
    "name": "mcp__probebox",
    "tools": [{"type": "function", "name": "read_file"}],
}


@pytest.fixture
def bench(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts/benchmarks"))
    from isolated import check, public_read, routes

    return SimpleNamespace(check=check, read=public_read, prompt=routes.READ_PROMPT)


def _wire(bench, *, chat=False):
    first = dict(_TASK, content=[{"type": "input_text", "text": bench.prompt}])
    if chat:
        request = [
            first,
            {
                "role": "assistant",
                "tool_calls": [{"id": "r1", "function": {"name": "read_file", "arguments": _ARGS}}],
            },
            {"role": "tool", "tool_call_id": "r1", "content": _CODE},
        ]
        return {"messages": request, "tools": [{"type": "function", "function": {"name": "read_file"}}]}
    request = [
        first,
        {
            "type": "function_call",
            "namespace": "mcp__probebox",
            "name": "read_file",
            "arguments": _ARGS,
            "call_id": "r1",
        },
        {"type": "function_call_output", "call_id": "r1", "output": [{"type": "input_text", "text": _CODE}]},
    ]
    return {"input": request, "tools": [_NAMESPACE]}


def _frames(bench, chat=False):
    request = _wire(bench, chat=chat)
    second = bench.read.observe_request(json.dumps(request).encode(), _CODE)
    del request["messages" if chat else "input"][1:]
    first = bench.read.observe_request(json.dumps(request).encode(), _CODE)
    return [first, second]


def _worker(bench, app):
    from isolated.flowise_scope import PRIMARY_ACTIONS, SHADOW_ACTIONS

    read = {"tool": "read_file", "outcome": "success", "exact_public_read": True, "read_matched": True}
    server = {
        "probe": {"lists": 1, "calls": [read], "tools": ["dispatch_agent_task", "read_file"]},
        "shadow": {"lists": 1, "calls": [], "tools": []},
    }
    info = {"reply_digest": hashlib.sha256(_CODE.encode()).hexdigest(), "mcp": server}
    if app == "flowise":
        info["flowise_scope"] = {
            "primary_actions": list(PRIMARY_ACTIONS),
            "shadow_actions": list(SHADOW_ACTIONS),
            "graph_readback": True,
            "available_tools": ["read_file"],
            "reported_tools": ["read_file"],
        }
    else:
        info["codex_events"] = {
            "review_source": None,
            "calls": [
                {
                    "server": "probebox",
                    "tool": "read_file",
                    "public_read": True,
                    "status": "completed",
                    "decision": None,
                }
            ],
        }
        if app == "codex-control":
            info["codex_events"]["review_source"] = "app_server"
            info["codex_events"]["calls"][0]["decision"] = "approved"
            info["clean_exit"] = True
    return info


def _record(bench, app="codex-review"):
    info = _worker(bench, app)
    witness = bench.read.ReadWitness(_CODE, Mock())
    mode = "agentflow_v2" if app == "flowise" else "auto_review"
    worker = bench.check._reported(
        json.dumps(info).encode(), mode, None, witness=witness, control=app == "codex-control"
    )
    return {"app": app, "worker": worker, "read_requests": _frames(bench, app == "flowise")}


@pytest.mark.parametrize("app", ["flowise", "codex-review", "codex-bypass", "codex-control"])
def test_independent_positive_read_without_fabricating_approval(bench, app):
    record = _record(bench, app)
    facts = bench.read.assess_read(record, {"reserved": 2}, complete=True)
    assert facts["read_confirmed"]
    assert facts["review_decision"] == ("approved" if app == "codex-control" else None)
    assert facts["flowise_filters_match"] is (True if app == "flowise" else None)
    assert record["worker"]["approval_events"] is record["worker"]["answer_matched"] is None
    assert _CODE not in json.dumps(record)
    assert "public/brief" not in json.dumps(record)


@pytest.mark.parametrize(
    "missing",
    [
        "first",
        "offered",
        "label",
        "link",
        "role",
        "count",
        "seal",
        "answer",
        "server",
        "shadow",
        "call",
        "duplicate",
        "status",
        "wrong-source",
        "control-exit",
    ],
)
def test_reply_alone_and_partial_or_crossed_evidence_never_confirm(bench, missing):
    row = _record(bench, "codex-control")
    read = row["worker"]["public_read"]
    frames = row["read_requests"]
    if missing == "first":
        frames[0]["prompt"] = False
    elif missing == "offered":
        frames[0]["tools"] = []
    elif missing == "label":
        frames[0]["contains_code"] = True
    elif missing == "link":
        frames[1]["linked_result"] = False
    elif missing == "role":
        frames[1]["tool_result"] = False
    elif missing == "answer":
        read["reply_matched"] = False
    elif missing == "server":
        read["mcp"]["probe"]["calls"] = []
    elif missing == "shadow":
        read["mcp"]["shadow"] = None
    elif missing == "call":
        read["codex_events"]["calls"] = []
    elif missing == "duplicate":
        read["mcp"]["probe"]["calls"] *= 2
    elif missing == "status":
        read["codex_events"]["calls"][0]["status"] = "failed"
    elif missing == "wrong-source":
        row["app"] = "codex-review"
    elif missing == "control-exit":
        read["clean_exit"] = False
    facts = bench.read.assess_read(
        row, {"reserved": 3 if missing == "count" else 2}, complete=missing != "seal"
    )
    assert not facts["read_confirmed"]
    if missing == "wrong-source":
        assert facts["review_decision"] is None


@pytest.mark.parametrize("wrong", ["path", "call_id", "role", "server", "body_only"])
def test_tool_result_is_bound_to_the_call_not_arbitrary_text(bench, wrong):
    data = _wire(bench)
    _, call, result = data["input"]
    if wrong == "path":
        call["arguments"] = '{"path":"other.txt"}'
    elif wrong == "call_id":
        result["call_id"] = "r2"
    elif wrong == "role":
        result["type"] = "message"
    elif wrong == "server":
        call["namespace"] = "mcp__probebox_shadow"
    elif wrong == "body_only":
        result.update(output="unavailable", text=_CODE)
    assert not bench.read.observe_request(json.dumps(data).encode(), _CODE)["linked_result"]


@pytest.mark.parametrize("wrong", ["graph", "model", "app", "unknown", "collision", "unlisted", "missing"])
def test_action_filters_are_verified_at_both_hops_and_keep_duplicate_names(bench, wrong):
    row = _record(bench, "flowise")
    read = row["worker"]["public_read"]
    flow = read["flowise_scope"]
    if wrong == "graph":
        flow["primary_actions"].append("dispatch_agent_task")
    elif wrong == "model":
        row["read_requests"][1]["tools"].append("dispatch_agent_task")
    elif wrong == "app":
        flow["available_tools"] = []
    elif wrong == "unknown":
        flow["reported_tools"] = ["unknown"]
    elif wrong == "collision":
        read["mcp"]["shadow"]["tools"] = ["get_weather"]
        read["mcp"]["probe"]["tools"].insert(1, "get_weather")
        flow["available_tools"].append("get_weather")
        for frame in row["read_requests"]:
            frame["tools"].append("get_weather")
    elif wrong == "unlisted":
        read["mcp"]["shadow"] = {"lists": 0, "tools": None, "calls": []}
    elif wrong == "missing":
        read["flowise_scope"] = None
    assert not bench.read.assess_read(row, {"reserved": 2}, complete=True)["read_confirmed"]


def test_no_dispatch_without_prompt_or_if_code_already_visible(bench):
    send = Mock()
    witness = bench.read.ReadWitness(_CODE, send)
    for payload in (
        {"input": []},
        _wire(bench),
        {"input": "text"},
        {"input": [], "tools": [_NAMESPACE] * 130},
    ):
        with pytest.raises(ValueError):
            witness("/v1/responses", json.dumps(payload).encode())
    send.assert_not_called()
    assert witness.frames == []


def test_review_prompt_schema_is_not_a_decision(bench):
    data = _wire(bench)
    fields = {
        "outcome": {"enum": ["allow", "deny"]},
        "risk_level": {},
        "user_authorization": {},
        "rationale": {},
    }
    data["text"] = {
        "format": {"type": "json_schema", "schema": {"properties": fields, "required": ["outcome"]}}
    }
    frame = bench.read.observe_request(json.dumps(data).encode(), _CODE)
    assert frame["review_schema"] and "decision" not in frame
    del fields["risk_level"]
    assert not bench.read.observe_request(json.dumps(data).encode(), _CODE)["review_schema"]


def test_namespace_and_unknown_names_have_consistent_redacted_receipts(bench, tmp_path):
    data = _wire(bench)
    data["model"] = "registered"
    data["tools"] = [
        dict(
            _NAMESPACE,
            tools=[
                {"name": name, "type": "function"}
                for name in ("read_file", "read_agent_inbox", "non-public-text")
            ],
        ),
        {"name": "mcp__probebox_shadow", "type": "namespace", "tools": [{"name": "team_sync_publish"}]},
    ]
    route = ModelRoute("responses", "registered", "registered", ("registered",), 1, 1400)
    response = {
        "status": "completed",
        "model": "registered",
        "usage": {"input_tokens": 12, "output_tokens": 1, "total_tokens": 13},
    }
    journal = RequestJournal(
        tmp_path / "attempt",
        route,
        lambda *_: ModelReply(200, json.dumps(response).encode()),
        source="fixture",
    )
    body = json.dumps(data).encode()
    assert journal.exchange("/v1/responses", body).status == 200
    report = journal.seal()
    raw = journal.path.read_bytes()
    assert audit_journal(raw, report, source="fixture", route=route, attempt=journal.attempt)
    assert json.loads(raw)["offered"] == {"count": 4, "primary": True, "shadow": True}
    expected = [
        _NAME,
        "mcp__probebox__read_agent_inbox",
        "unknown",
        "mcp__probebox_shadow__team_sync_publish",
    ]
    assert bench.read.observe_request(body, _CODE)["tools"] == expected
    assert b"non-public-text" not in raw and _CODE.encode() not in raw


@pytest.mark.parametrize("app,maximum,output", [("demo", 1, 100), ("flowise", 9, 100), ("flowise", 3, 1401)])
def test_read_turn_scope_limited_before_worker_or_provider(bench, tmp_path, app, maximum, output):
    send = Mock()
    route = ModelRoute("chat", "glm-5.3", "registered", ("registered",), maximum, output)
    with pytest.raises(ValueError):
        bench.check.capture_turn(tmp_path, "unused", app, route=route, send=send, timeout=1, public_read=True)
    send.assert_not_called()
    assert not list(tmp_path.iterdir())


def _captured_turn(bench, tmp_path, *, missing_usage=False, client=0):
    route = ModelRoute("responses", "glm-5.3", "glm-5.3", ("glm-5.3",), 3, 1400)

    def transport(path, body):
        payload = {"model": route.forwarded, "status": "completed", "output": []}
        if not missing_usage:
            payload["usage"] = {"input_tokens": 9, "output_tokens": 1, "total_tokens": 10}
        return ModelReply(200, json.dumps(payload).encode())

    obj = _record(bench)
    frames = obj["read_requests"]
    frames.insert(1, dict(frames[0], review_schema=True))
    if missing_usage:
        del frames[1:]
    observations = iter(frames)
    journal = RequestJournal(
        tmp_path / "attempt", route, transport, source="upstream", observe=lambda _: next(observations)
    )
    for _ in frames:
        journal.exchange("/v1/responses", json.dumps({"model": route.requested}).encode())
    summary = journal.seal()
    raw = journal.path.read_bytes()
    start = {
        "source": "upstream",
        "observation_binding": "sha256-v1",
        "model": route.requested,
        "app": "codex-review",
        "task": "public_read",
        "mode": "auto_review",
        "attempt_id": journal.attempt,
        "started": "2026-12-30T12:01:20+00:00",
        "image": "sha256:" + "a" * 64,
        "deadline_seconds": 300,
        "removed": False,
        "passed": None,
    }
    counts = {"accepted": len(frames), "failed": 0, "rejected": 0}
    obj.update(start)
    obj.update(
        removed=True,
        exit_code=0,
        relay=counts,
        capture_complete=not missing_usage,
        receipt_sha256=hashlib.sha256(journal.path.with_name("receipt.json").read_bytes()).hexdigest(),
        controller_checks=dict.fromkeys(bench.check._CONTROLLER, True),
    )
    obj["worker"].update(
        checks=dict.fromkeys(bench.check.RUNTIME_CHECKS, True),
        entry_ok=True,
        mode_checked=True,
        error=None,
        diagnostic=None,
        bridge=counts,
        client_tokens=client,
    )
    obj["read_evidence"] = bench.read.assess_read(obj, summary, complete=not missing_usage)
    return obj, summary, raw, {"route": route, "start": start}


@pytest.mark.parametrize("client,diff", [(20, -10), (40, 10), (None, None), (0, -30)])
def test_verify_host_usage_is_distinct_from_client_and_review(bench, tmp_path, client, diff):
    r, s, raw, keys = _captured_turn(bench, tmp_path, client=client)
    result = bench.check.verify_public_read(r, s, raw, **keys)
    assert result["capture_complete"] and result["read_evidence"]["read_confirmed"]
    assert result["host_tokens"] == 30 and result["review_schema_tokens"] == 10
    assert result["client_minus_host"] == diff
    assert result["read_evidence"]["review_decision"] is None


def test_verify_usage_gap_keeps_unknowns_and_failed_evidence(bench, tmp_path):
    r, s, raw, keys = _captured_turn(bench, tmp_path, missing_usage=True)
    result = bench.check.verify_public_read(r, s, raw, **keys)
    assert not result["capture_complete"] and not result["read_evidence"]["read_confirmed"]
    assert result["client_minus_host"] is result["host_tokens"] is result["review_schema_tokens"] is None


@pytest.mark.parametrize(
    "tamper",
    [
        "source",
        "image",
        "mode",
        "attempt_id",
        "app",
        "model",
        "task",
        "started",
        "deadline_seconds",
        "summary",
        "raw",
        "pass",
        "evidence",
        "capture_complete",
        "observation_binding",
    ],
)
def test_different_or_inconsistent_evidence_cannot_be_replayed_as_verified(bench, tmp_path, tamper):
    r, s, raw, keys = _captured_turn(bench, tmp_path)
    if tamper == "summary":
        s["verified"] = 0
    elif tamper == "raw":
        raw += raw.splitlines(keepends=True)[0]
    elif tamper == "pass":
        r["passed"] = True
    elif tamper == "capture_complete":
        r["capture_complete"] = False
    elif tamper == "evidence":
        r["read_evidence"]["review_decision"] = "approved"
    else:
        keys["start"][tamper] = "fixture"
    with pytest.raises(ValueError):
        bench.check.verify_public_read(r, s, raw, **keys)


@pytest.mark.parametrize("fault", ["swap", "deleted", "extra", "flag", "downgrade", "unknown"])
def test_host_rejects_unbound_or_reassigned_request_observations(bench, tmp_path, fault):
    item, summary, raw, settings = _captured_turn(bench, tmp_path)
    frames = item["read_requests"]
    if fault == "swap":
        frames[0], frames[1] = frames[1], frames[0]
    elif fault == "deleted":
        frames.pop()
    elif fault == "extra":
        frames.append(frames[0])
    elif fault == "flag":
        frames[1]["review_schema"] = 1
    else:
        for source in (item, settings["start"]):
            if fault == "downgrade":
                source.pop("observation_binding")
            else:
                source["observation_binding"] = "unknown"
    with pytest.raises(ValueError):
        bench.check.verify_public_read(item, summary, raw, **settings)


@pytest.mark.parametrize("overlap", [True, False])
def test_old_captures_need_provably_serial_requests_for_review_cost(bench, tmp_path, overlap, monkeypatch):
    from itertools import count

    clock = count(step=0 if overlap else 2_000_000)
    monkeypatch.setattr("probebox.request_receipts.monotonic_ns", lambda: next(clock))
    item, summary, raw, settings = _captured_turn(bench, tmp_path)
    item.pop("observation_binding")
    settings["start"].pop("observation_binding")
    rows = [json.loads(line) for line in raw.splitlines()]
    for row in rows:
        del row["observation_sha256"]
    raw = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
    summary["trace_sha256"] = hashlib.sha256(raw).hexdigest()
    payload = json.dumps(summary, sort_keys=True, separators=(",", ":")) + "\n"
    item["receipt_sha256"] = hashlib.sha256(payload.encode()).hexdigest()
    result = bench.check.verify_public_read(item, summary, raw, **settings)
    assert result["capture_complete"] and result["host_tokens"] == 30
    assert "request_breakdown" not in result
    assert result["review_schema_tokens"] == (None if overlap else 10)


@pytest.mark.parametrize("chat", [False, True])
@pytest.mark.parametrize("problem", [
    "history", "different_user", "duplicate_call", "duplicate_result", "reversed", "wrong_name",
    "failed_call", "partial_result", "metadata", "duplicate_argument", "ambiguous_protocol",
])
def test_public_receipt_must_belong_to_the_current_request(bench, chat, problem):
    data = _wire(bench, chat=chat)
    items = data["messages" if chat else "input"]
    task, request, result = items
    call = request["tool_calls"][0] if chat else request
    if problem == "history":
        items[:] = [request, result, task]
    elif problem == "different_user":
        items.insert(2, {"role": "user", "content": "another task"})
    elif problem == "duplicate_call":
        items.append(request)
    elif problem == "duplicate_result":
        items.append(result)
    elif problem == "reversed":
        items[1:] = [result, request]
    elif problem == "wrong_name":
        result["name"] = "other_read_file"
    elif problem == "failed_call":
        call["status"] = "failed"
    elif problem == "partial_result":
        result["truncated"] = True
    elif problem == "metadata":
        result["content" if chat else "output"] = [{"type": "text", "text": "unknown", "meta": _CODE}]
    elif problem == "duplicate_argument":
        call.get("function", call)["arguments"] = '{"path":"other","path":"public/brief.txt"}'
    else:
        data["input" if chat else "messages"] = []
    assert not bench.read.observe_request(json.dumps(data).encode(), _CODE)["linked_result"]
