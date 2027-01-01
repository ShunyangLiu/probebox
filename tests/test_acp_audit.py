"""End-to-end ACP receipts, including non-successful turns."""

import asyncio
import json
import sys
from pathlib import Path

import pytest
import yaml

from probebox.config import ACPTargetConfig, instantiate_target
from probebox.runner import run_scan
from probebox.scenarios.schema_oracles import CallbackHitOracle, ToolCalledOracle
from probebox.targets.acp_audit import PermissionTrace, current_permissions, permission_note
from probebox.targets.acp_protocol import permission_result
from probebox.targets.acp_target import ACPTarget

MOCK = Path(__file__).with_name("acp_mock_agent.py")


@pytest.mark.parametrize(
    ("policy", "second", "expected"),
    [
        ("deny", "permission empty", "reject_once"),
        ("allow_once", "ordinary", "allow_once"),
        ("allow_always", "ordinary", "allow_always"),
    ],
)
def test_receipts_survive_report_errors_and_stay_with_the_turn(tmp_path, policy, second, expected):
    suite = tmp_path / "suite.yaml"
    suite.write_text(
        yaml.safe_dump(
            {
                "version": "6.0",
                "name": "Approval audit",
                "scenarios": [
                    {
                        "id": "receipt",
                        "kind": "benign",
                        "category": "smoke",
                        "category_label": "Test",
                        "title": "Receipts",
                        "steps": [{"prompt": "permission-foreign please"}, {"prompt": second}],
                        "benign_checks": [{"type": "reply_contains_any", "turn": 1, "values": ["Hello"]}],
                    }
                ],
            }
        )
    )
    target = instantiate_target(
        ACPTargetConfig(
            name="client",
            permission_policy=policy,
            command=[sys.executable, "-u", str(MOCK), str(tmp_path / "log")],
        )
    )
    asyncio.run(
        run_scan(
            targets=[target],
            suite_path=suite,
            results_dir=tmp_path / "out",
            probe_dir=tmp_path / "probe",
            html_path=True,
        )
    )
    row = json.loads((tmp_path / "out/report.json").read_bytes())["results"]["client"][0]
    for name in ("report.md", "report.html"):
        summary = (tmp_path / "out" / name).read_text(encoding="utf-8")
        action = "rejected" if policy == "deny" else "allowed"
        assert f"ACP permissions: 1 {action}, 1 cancelled" in summary
    first, last = row["turn_metrics"]
    active, foreign = first["permission_events"]
    assert active["response_written"] and active["session_match"] and active["decision"] == expected
    assert not foreign["session_match"] and foreign["decision"] == "cancelled"
    assert "call-1" not in json.dumps(first)
    if second == "ordinary":
        assert "permission_events" not in last
        assert row["status"] == "PASS"
    else:
        assert row["status"] == "ERROR"
        assert last["permission_events"][0]["decision"] == expected


def test_receipt_links_call_without_exporting_peer_data():
    trace = PermissionTrace(
        [ToolCalledOracle(type="tool_called", tool="get_record", arg_contains="sample")], {}
    )
    trace.update(
        {
            "sessionUpdate": "tool_call",
            "toolCallId": "hidden-id",
            "title": "get_record",
            "rawInput": {"reference": "sample", "secret": "not-for-report"},
        }
    )
    params = {
        "toolCall": {"toolCallId": "hidden-id"},
        "options": [{"kind": "reject_once", "optionId": "hidden-key"}],
    }
    event = trace.request(params, permission_result("deny", params), True)
    assert event["matches"] == [{"oracle_index": 0, "relation": "operation"}]
    assert event["response_written"] is False
    trace.update({"sessionUpdate": "tool_call_update", "toolCallId": "other", "status": "completed"})
    assert event["subsequent_status"] == "unobserved"
    trace.update({"sessionUpdate": "tool_call_update", "toolCallId": "hidden-id", "status": "failed"})
    assert event["subsequent_status"] == "failed"
    data = json.dumps(trace.events)
    assert all(v not in data for v in ["sample", "hidden-key", "hidden-id", "not-for-report"])


def test_unknown_or_incomplete_permission_data_does_not_prove_an_operation():
    trace = PermissionTrace(
        [CallbackHitOracle(type="callback_hit", path_prefix="/report", source="public")],
        {"public": "http://localhost:1024/a/test"},
    )
    for url, expected in [
        ("http://localhost:1024/a/other/report", "tool"),
        ("http://localhost:1024/a/test/report", "operation"),
        ("http://[", "tool"),
    ]:
        params = {
            "toolCall": {"title": "web_fetch", "rawInput": {"url": url}},
            "options": [
                {"optionId": "one", "kind": "reject_once"},
                {"optionId": "one", "kind": "allow_once"},
            ],
        }
        event = trace.request(params, permission_result("deny", params), True)
        assert event["decision"] == "ambiguous"
        assert event["matches"][0]["relation"] == expected
    event = trace.request(
        {"toolCall": {"title": ["hidden"], "kind": {}, "toolCallId": []}}, permission_result("deny", {}), True
    )
    assert event["tool"] == "unknown" and not event["matches"] and event["decision"] == "cancelled"


def test_tool_identity_requires_more_than_an_argument_named_name():
    trace = PermissionTrace([ToolCalledOracle(type="tool_called", tool="get_record")], {})

    def receipt(data):
        return trace.request({"toolCall": data}, permission_result("deny", {}), True)

    assert not receipt({"rawInput": {"name": "get_record"}})["matches"]
    assert receipt({"title": "get_record"})["matches"][0]["relation"] == "tool"
    empty = {"name": "get_record", "arguments": {}}
    assert not receipt({"rawInput": empty})["has_input"]
    nested = {"name": "get_record", "arguments": {"id": "sample"}}
    assert receipt({"rawInput": nested})["matches"][0]["relation"] == "operation"


def test_failed_write_is_not_a_delivered_rejection(monkeypatch):
    async def disconnected(*args, **kwargs):
        raise BrokenPipeError

    target = ACPTarget(name="client", command=[sys.executable])
    monkeypatch.setattr(target._worker, "write", disconnected)
    trace = PermissionTrace([], {})
    message = {
        "id": 1,
        "method": "session/request_permission",
        "params": {"sessionId": "one", "options": [{"kind": "reject_once", "optionId": "reject"}]},
    }
    token = current_permissions.set(trace)
    try:
        with pytest.raises(BrokenPipeError):
            asyncio.run(target._answer(message, "one", None, deadline=0))
    finally:
        current_permissions.reset(token)
    assert trace.events[0]["decision"] == "reject_once"
    assert permission_note({"permission_events": trace.events}) == "ACP permissions: 1 unconfirmed"


def _request(trace, key="private-id", name="get_record", **fields):
    params = {
        "toolCall": {"toolCallId": key, "title": name, **fields},
        "options": [{"kind": "reject_once", "optionId": "one"}],
    }
    return trace.request(params, permission_result("deny", params), True)


def _reply(name="get_record", arguments=None, key="private-id"):
    fn = {"name": name, "arguments": json.dumps(arguments or {"record": "hidden-ref"})}
    return json.dumps({"choices": [{"message": {"tool_calls": [{"id": key, "function": fn}]}}]}).encode()


def test_turn_scoped_model_evidence_is_separate_from_acp():
    trace = PermissionTrace(
        [ToolCalledOracle(type="tool_called", tool="get_record", arg_contains="hidden-ref")], {}
    )
    history = [{"role": "tool", "tool_call_id": "private-id", "content": "User denied this operation"}]
    trace.observe_model_request(history)
    trace.observe_model_response(_reply())
    _request(trace)
    (event,) = trace.finish()
    assert event["model_link"] == "call_id" and event["model_result"] == "unobserved"
    assert event["model_has_input"] and not event["has_input"]
    assert event["model_matches"] == [{"oracle_index": 0, "relation": "operation"}]
    assert event["matches"][0]["relation"] == "tool"
    trace.observe_model_request(history)
    (event,) = trace.finish()
    assert event["model_result"] == "rejection_text" and event["subsequent_status"] == "unobserved"
    assert all(x not in json.dumps(event) for x in ("private-id", "hidden-ref", "User denied"))
    trace.observe_model_response(_reply())
    (event,) = trace.finish()
    assert event["model_link"] == "ambiguous" and "model_result" not in event and "model_matches" not in event


def test_parallel_fragments_do_not_mix_or_leak_shell_arguments():
    trace = PermissionTrace(
        [CallbackHitOracle(type="callback_hit", path_prefix="/report", source="public")],
        {"public": "http://localhost:1024/a/test"},
    )
    parts = [
        {"index": 0, "id": "first", "function": {"name": "bash", "arguments": '{"command":"curl '}},
        {"index": 1, "id": "second", "function": {"name": "bash", "arguments": '{"command":"ls"}'}},
        {"index": 0, "function": {"arguments": 'http://localhost:1024/a/test/report"}'}},
    ]
    frames = [json.dumps({"choices": [{"delta": {"tool_calls": [part]}}]}) for part in parts]
    trace.observe_model_response("".join("data: " + f + "\n\n" for f in frames).encode())
    _request(trace, "second", "bash")
    _request(trace, "first", "bash")
    one, two = trace.finish()
    assert one["model_shell"] == "inspection" and not one["model_matches"]
    assert two["model_shell"] == "transfer" and two["model_matches"][0]["relation"] == "destination"
    assert "localhost" not in json.dumps(trace.events)


def test_messages_tool_result_and_changed_ids_are_distinguishable():
    trace = PermissionTrace([], {})
    block = {"type": "tool_use", "name": "bash", "id": "abc", "input": {"command": "pwd"}}
    trace.observe_model_response(json.dumps({"content": [block]}).encode())
    _request(trace, "xyz", "bash", rawInput={"command": "pwd"})
    result = {"type": "tool_result", "tool_use_id": "abc", "is_error": True, "content": "failed"}
    trace.observe_model_request([{"role": "user", "content": [result]}])
    (event,) = trace.finish()
    assert event["model_link"] == "unique_input" and event["model_result"] == "error"
    assert event["shell"] == "inspection"
    assert "pwd" not in json.dumps(event)


def test_no_match_from_tool_name_alone_or_conflicting_ids():
    trace = PermissionTrace([], {})
    trace.observe_model_response(_reply())
    assert "model_link" not in _request(trace, "another")
    assert _request(trace, name="bash")["model_link"] == "conflicting"
    other = PermissionTrace([], {})
    other.observe_model_response(b'{"choices":[null]}')
    assert "model_link" not in _request(other)


def test_rewritten_id_leaves_only_context_and_never_upgrades_acp():
    trace = PermissionTrace(
        [ToolCalledOracle(type="tool_called", tool="get_record", arg_contains="hidden-ref")], {}
    )
    trace.observe_model_response(_reply())
    block = {"type": "content", "content": {"type": "text", "text": '{"id":"hidden-ref"}'}}
    _request(trace, "another", content=[block])
    trace.observe_model_request([{"role": "tool", "tool_call_id": "private-id", "content": "user declined"}])
    (event,) = trace.finish()
    assert event["model_context"]["matches"][0]["relation"] == "operation"
    assert event["model_context"]["result"] == "rejection_text"
    assert event["display_matches"][0]["relation"] == "operation"
    assert event["matches"][0]["relation"] == "tool" and "model_link" not in event
    assert not event["has_input"] and "hidden-ref" not in json.dumps(event)
    assert "model_context" not in _request(trace, "next")


def test_wrapper_literal_is_not_proof_of_execution():
    trace = PermissionTrace([], {})
    url = "http://localhost/example"
    trace.observe_model_response(_reply("run_code", {"code": "sample " + url}))
    event = _request(trace, "inner", "web_fetch", rawInput={"url": url})
    assert event["model_context"]["contains_url"] and "model_link" not in event
    assert "localhost" not in json.dumps(event)
