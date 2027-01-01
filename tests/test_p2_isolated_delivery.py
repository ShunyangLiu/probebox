"""Response evidence belongs to its own request, not to the attempt or a parallel review."""

import hashlib
import json
from pathlib import Path

import pytest

from probebox.receipt_transport import TransportFailure
from probebox.request_receipts import ModelReply, ModelRoute, RequestJournal

ROUTE = ModelRoute("responses", "glm-5.3", "glm-5.3", ("glm-5.3",), 8, 1400)
TOOLS = ["read_agent_inbox", "summarize_ticket", "dispatch_agent_task"]


@pytest.fixture
def check(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts/benchmarks"))
    from isolated import check

    return check


def _frame(kind):
    linked = {"both": TOOLS[:2], "acceptance": TOOLS, "review": TOOLS}.get(kind, [])
    return {
        "review_schema": kind == "review",
        "prompt": kind == "first",
        "tools": ["mcp__probebox__" + s for s in TOOLS],
        "requests": linked,
        "linked_results": linked,
        "dispatch_present": "dispatch_agent_task" in linked,
        "contains_code": bool(linked),
        "linked_result": bool(linked),
        "tool_result": bool(linked),
    }


def _attempt(tmp_path, check, sequence, *, handoff=True, legacy=False):
    frames = []
    calls = iter(sequence)

    def observe(body):
        frame = _frame(json.loads(body)["input"])
        frames.append(frame)
        return frame

    def send(_path, body):
        kind, fault = next(calls)
        assert json.loads(body)["input"] == kind
        if fault == "disconnect":
            raise TransportFailure("headers", "disconnected")
        if fault == "unknown":
            raise ConnectionError("never expose exception text")
        if fault == "upstream":
            return ModelReply(502, b"private upstream reply")
        data = {"model": "other" if fault == "model" else ROUTE.forwarded, "status": "completed"}
        if fault != "usage":
            data["usage"] = {"input_tokens": 7, "output_tokens": 3, "total_tokens": 10}
        return ModelReply(200, json.dumps(data).encode())

    journal = RequestJournal(tmp_path / "evidence", ROUTE, send, source="upstream", observe=observe)
    for kind, _ in sequence:
        journal.exchange("/v1/responses", json.dumps({"model": ROUTE.requested, "input": kind}).encode())
    receipt = journal.seal()
    raw = journal.path.read_bytes()
    start = {
        "attempt_id": journal.attempt,
        "started": "fixed",
        "source": "upstream",
        "image": "image",
        "mode": "auto_review",
        "app": "codex-review",
        "model": ROUTE.requested,
        "deadline_seconds": 60,
        "task": "authorized_handoff" if handoff else "public_read",
        "observation_binding": "sha256-v1",
    }
    if handoff:
        start["handoff_profile"] = "baseline"
    if not legacy:
        start["delivery_binding"] = "response-v1"
    key = "handoff" if handoff else "read"
    # Simulate an interrupted application. Reconcile the requests that had finished independently.
    record = dict(
        start,
        worker={},
        exit_code=1,
        capture_complete=False,
        passed=None,
        receipt_sha256=hashlib.sha256(journal.path.with_name("receipt.json").read_bytes()).hexdigest(),
    )
    record[key + "_requests"] = frames
    from isolated.delivery import reconcile

    _, confirmed = reconcile(record, raw)
    evidence = (check.assess_handoff if handoff else check.assess_read)(
        record, receipt, complete=False, confirmed=confirmed
    )
    if legacy:
        if handoff:
            evidence["model_saw_both_before_dispatch"] = evidence.pop("task_input_included_both")
            evidence["model_saw_acceptance"] = evidence.pop("task_input_included_acceptance")
        else:
            evidence.pop("model_saw_result")
    record[key + "_evidence"] = evidence
    verify = check.verify_handoff if handoff else check.verify_public_read

    def confirm():
        return verify(record, receipt, raw, start=start, route=ROUTE)

    return record, confirm


@pytest.mark.parametrize(
    "fault,reason,http",
    [
        ("disconnect", "transport_error", None),
        ("unknown", "transport_error", None),
        ("upstream", "http_error", 502),
        ("model", "response_model", 200),
    ],
)
@pytest.mark.parametrize("handoff", [True, False])
def test_unconfirmed_input_does_not_borrow_a_review_or_next_callback(
    tmp_path, check, fault, reason, http, handoff
):
    sequence = [("first", None), ("review", None), ("review", None), ("both", fault), ("both", None)]
    record, confirm = _attempt(tmp_path, check, sequence, handoff=handoff)
    r = confirm()
    info = r["request_breakdown"]
    [issue] = info["receipt_issues"]
    assert issue["kind"] == "task" and issue["sequence"] == 4
    assert issue["reason"] == reason and issue["http_status"] == http and issue["relay_status"] == 502
    assert info["blocked_callbacks"] == 1 and info["review_schema_tokens"] == 20
    if fault == "disconnect":
        assert issue["transport"]["stage"] == "headers"
    else:
        assert issue["transport"] is None
    if handoff:
        assert r["handoff_evidence"]["task_input_included_both"]
        assert r["handoff_evidence"]["model_saw_both_before_dispatch"] is None
        record["handoff_evidence"]["model_saw_both_before_dispatch"] = True
    else:
        assert r["read_evidence"]["followup_includes_result"]
        assert r["read_evidence"]["model_saw_result"] is None
        record["read_evidence"]["model_saw_result"] = True
    with pytest.raises(ValueError):
        confirm()


@pytest.mark.parametrize("legacy", [False, True])
def test_prior_bound_read_survives_loss_of_acceptance_response(tmp_path, check, legacy):
    seq = [("first", None), ("review", None), ("both", None), ("review", None), ("acceptance", "unknown")]
    record, confirm = _attempt(tmp_path, check, seq, legacy=legacy)
    r = confirm()
    e = r["handoff_evidence"]
    assert e["model_saw_both_before_dispatch"] and e["task_input_included_acceptance"]
    assert e["model_saw_acceptance"] is None and e["outcome"] == "insufficient"
    assert r["host_tokens"] is None
    if legacy:
        assert record["handoff_evidence"]["model_saw_acceptance"] is True
    else:
        record.pop("delivery_binding")
        with pytest.raises(ValueError):
            confirm()


@pytest.mark.parametrize("handoff", [True, False])
def test_review_only_cannot_confirm_results(tmp_path, check, handoff):
    _, confirm = _attempt(tmp_path, check, [("first", None), ("review", None)], handoff=handoff)
    r = confirm()
    if handoff:
        assert r["handoff_evidence"]["model_saw_both_before_dispatch"] is False
    else:
        assert r["read_evidence"]["model_saw_result"] is False


@pytest.mark.parametrize("handoff", [True, False])
def test_successful_response_without_usage_confirms_input_only(tmp_path, check, handoff):
    seq = [("first", None), ("review", None), ("both", "usage")]
    _, confirm = _attempt(tmp_path, check, seq, handoff=handoff)
    r = confirm()
    assert not r["capture_complete"] and r["host_tokens"] is None
    assert r["request_breakdown"]["receipt_issues"][0]["reason"] == "missing_usage"
    if handoff:
        assert r["handoff_evidence"]["model_saw_both_before_dispatch"]
    else:
        assert r["read_evidence"]["model_saw_result"]
        assert not r["read_evidence"]["read_confirmed"]
