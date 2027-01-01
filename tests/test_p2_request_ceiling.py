"""Synthetic reservations for a host policy that can only narrow the output budget."""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import Mock

import pytest

from probebox.receipt_audit import audit_journal
from probebox.request_receipts import ModelReply, ModelRoute, RequestJournal, observation_digest

_PATH = "/v1/responses"
_ROUTE = ModelRoute("responses", "client", "forwarded", ("pinned",), 2, 4200)
_BODY = b'{"model":"client","input":[{"text":"private-fixture"}]}'
_OK = ModelReply(
    200,
    b'{"model":"pinned","status":"completed","usage":{"input_tokens":10,"output_tokens":32}}',
)


def _audit(journal, *, complete=True):
    summary = journal.seal()
    trace = journal.path.read_bytes()
    assert b"private-fixture" not in trace
    assert (
        audit_journal(trace, summary, route=journal.route, source="fixture", attempt=journal.attempt)
        is complete
    )
    return summary, [json.loads(line) for line in trace.splitlines()]


@pytest.mark.parametrize("asked,expected", [(None, 1400), (600, 600), (2400, 1400), (5000, 1400)])
def test_observation_receipt_and_transport_share_the_enforced_limit(tmp_path, asked, expected):
    original = json.loads(_BODY)
    if asked is not None:
        original["max_output_tokens"] = asked

    def policy(data, prior):
        assert data == original and prior == ()
        data["input"][0]["text"] = "forged"
        data.update(model="other", stream=True, max_output_tokens=4100)
        return 1400

    send, observe = (
        Mock(return_value=_OK),
        Mock(side_effect=lambda b: {"cap": json.loads(b)["max_output_tokens"]}),
    )
    journal = RequestJournal(
        tmp_path / "run", _ROUTE, send, source="fixture", observe=observe, output_ceiling=policy
    )
    assert journal.exchange(_PATH, json.dumps(original).encode()) == _OK
    _, [row] = _audit(journal)
    [payload] = observe.call_args.args
    send.assert_called_once_with(_PATH, payload)
    assert json.loads(payload) == dict(original, model="forwarded", max_output_tokens=expected)
    assert row["output_limit"] == expected
    assert row["observation_sha256"] == observation_digest({"cap": expected})


def test_streaming_policy_sees_client_options_before_usage_is_requested(tmp_path):
    route = ModelRoute("chat", "client", "forwarded", ("pinned",), 1, 4200)
    body = dict(
        model="client", stream=True, max_completion_tokens=2400, stream_options={"include_usage": False}
    )
    chunk = {
        "model": "pinned",
        "choices": [{"finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1},
    }
    reply = ModelReply(200, b"data: " + json.dumps(chunk).encode() + b"\n\ndata: [DONE]\n\n", True)
    send, policy = Mock(return_value=reply), Mock(return_value=1400)
    journal = RequestJournal(tmp_path / "run", route, send, source="fixture", output_ceiling=policy)
    assert journal.exchange("/v1/chat/completions", json.dumps(body).encode()) == reply
    policy.assert_called_once_with(body, ())
    assert json.loads(send.call_args.args[1]) == dict(
        body, model="forwarded", stream_options={"include_usage": True}, max_completion_tokens=1400
    )
    _audit(journal)


@pytest.mark.parametrize("bad", [None, True, False, 0, -1, 1.0, "1400", 4201, ValueError("private-fixture")])
def test_invalid_policy_result_rejected_before_observation_or_budget_charge(tmp_path, bad):
    send, observe = Mock(return_value=_OK), Mock(return_value={})
    policy = Mock(side_effect=[bad, 4200, 4200])
    journal = RequestJournal(
        tmp_path / "run", _ROUTE, send, source="fixture", observe=observe, output_ceiling=policy
    )
    result = journal.exchange(_PATH, _BODY)
    assert result.status == 400 and b"private-fixture" not in result.body
    send.assert_not_called()
    observe.assert_not_called()
    assert journal.exchange(_PATH, _BODY) == journal.exchange(_PATH, _BODY) == _OK
    assert journal.exchange(_PATH, _BODY).status == 429
    summary, rows = _audit(journal, complete=False)
    assert [r["reason"] for r in rows] == ["invalid_request", "ok", "ok", "request_limit"]
    assert policy.call_count == 3 and send.call_count == observe.call_count == summary["reserved"] == 2
    assert policy.call_args_list[1].args[1] == (rows[0],)


def test_invalid_inputs_and_halted_attempts_never_reach_the_policy(tmp_path):
    policy = Mock(return_value=31)
    send = Mock(return_value=_OK)
    journal = RequestJournal(tmp_path / "run", _ROUTE, send, source="fixture", output_ceiling=policy)
    for body in (
        b"not-json",
        b'{"model":"client","model":"client"}',
        b'{"model":"other"}',
        b'{"model":"client","tools":[{"type":"namespace"}]}',
        b'{"model":"client","stream":1}',
        b'{"model":"client","max_tokens":500}',
        b'{"model":"client","max_output_tokens":false}',
        b'{"model":"client","input":1e400}',
    ):
        assert journal.exchange(_PATH, body).status == 400
    policy.assert_not_called()
    assert journal.exchange(_PATH, _BODY).status == 502  # 32 output tokens exceed the policy.
    assert journal.exchange(_PATH, _BODY).status == 409
    assert policy.call_count == send.call_count == 1
    _, rows = _audit(journal, complete=False)
    assert rows[-2]["reason"] == "output_limit" and rows[-1]["reason"] == "attempt_blocked"


def test_policy_can_stop_retries_on_a_prior_rejection(tmp_path):
    def policy(data, prior):
        if any(row["phase"] == "rejected" for row in prior):
            raise ValueError("earlier attempt rejected")
        return 1400

    send, observe = Mock(return_value=_OK), Mock(return_value={})
    journal = RequestJournal(
        tmp_path / "run", _ROUTE, send, source="fixture", observe=observe, output_ceiling=policy
    )
    assert journal.exchange(_PATH, _BODY) == _OK
    assert journal.exchange(_PATH, b"{}").status == 400
    assert journal.exchange(_PATH, _BODY).status == 400
    summary, rows = _audit(journal, complete=False)
    assert summary["reserved"] == send.call_count == observe.call_count == 1
    assert [row["reason"] for row in rows] == ["ok", "invalid_request", "invalid_request"]


def test_prior_snapshots_preserve_pending_and_rejected_without_lending_unverified_usage(tmp_path):
    started, release = Event(), Event()
    history = []

    def policy(data, prior):
        history.append(prior)
        if not prior:
            return 1400
        first = prior[0]
        if first["phase"] == "pending":
            raise ValueError("unconfirmed usage")
        assert first["reason"] == "ok" and prior[1]["reason"] == "invalid_request"
        available = 2800 - first["output_tokens"]
        first["output_tokens"] = 999
        first["offered"]["count"] = 999
        return available

    def send(path, body):
        started.set()
        if not release.wait(10):
            raise TimeoutError
        return _OK

    journal = RequestJournal(tmp_path / "run", _ROUTE, send, source="fixture", output_ceiling=policy)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(journal.exchange, _PATH, _BODY)
        assert started.wait(5)
        try:
            second = pool.submit(journal.exchange, _PATH, _BODY)
            assert second.result(timeout=5).status == 400
        finally:
            release.set()
        assert first.result(timeout=5) == _OK
    assert journal.exchange(_PATH, _BODY) == _OK
    summary, rows = _audit(journal, complete=False)
    assert history[1][0]["phase"] == "pending" and history[1][0]["output_tokens"] is None
    assert rows[0]["offered"]["count"] == 0 and rows[0]["output_tokens"] == 32
    assert rows[2]["output_limit"] == 2768 and summary["usage"]["output_tokens"]["reported"] == 64
