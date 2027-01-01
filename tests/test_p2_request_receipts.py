"""Local exchanges with a simulated transport. No endpoint or model is contacted."""

import hashlib
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest

from probebox import request_receipts as receipts
from probebox.request_receipts import ModelReply, ModelRoute, RequestJournal

_CHAT = "/v1/chat/completions"
_PRIVATE = "never-record-fixture-data"
_PROMPT = {"model": "client", "messages": [{"role": "user", "content": _PRIVATE}]}
_USAGE = {"prompt_tokens": 4, "completion_tokens": 3, "total_tokens": 7}
_RESPONSE = {
    "model": "pinned-alias",
    "id": _PRIVATE,
    "choices": [{"message": {"role": "assistant", "content": _PRIVATE}, "finish_reason": "stop"}],
    "usage": _USAGE,
}


def _body(obj):
    return json.dumps(obj).encode()


def _journal(tmp_path, send, *, protocol="chat", limit=1):
    route = ModelRoute(protocol, "client", "forwarded", ("pinned-alias",), limit, 8)
    return RequestJournal(tmp_path / "attempt", route, send, source="fixture")


def _rows(journal):
    return [json.loads(line) for line in journal.path.read_bytes().splitlines()]


def _seal(journal):
    summary = journal.seal()
    stored = journal.path.with_name("receipt.json").read_bytes()
    trace = journal.path.read_bytes()
    assert _PRIVATE.encode() not in trace + stored
    assert json.loads(stored) == json.loads(_body(summary))
    assert summary["trace_sha256"] == hashlib.sha256(trace).hexdigest()
    assert summary["rows"] == len(_rows(journal))
    assert summary["source"] == "fixture" and summary["attempt_id"] == journal.attempt
    return summary


@pytest.mark.parametrize(
    "change",
    [
        {"protocol": "custom"},
        {"requested": "unexpected model"},
        {"forwarded": ""},
        {"allowed_returns": ()},
        {"allowed_returns": ("good", "bad\nname")},
        {"max_requests": True},
        {"max_output_tokens": 0},
    ],
)
def test_invalid_route_cannot_start_an_attempt(change):
    options = dict(
        protocol="chat",
        requested="client",
        forwarded="forwarded",
        allowed_returns=("pinned-alias",),
        max_requests=1,
        max_output_tokens=8,
    )
    with pytest.raises(ValueError):
        ModelRoute(**{**options, **change})


def test_reserve_before_send_bound_concurrency_and_complete_in_reverse_order(tmp_path):
    entered = [threading.Event(), threading.Event()]
    release = [threading.Event(), threading.Event()]
    snapshots = []

    def send(path, data):
        index = len(snapshots)
        snapshots.append((path, json.loads(data), _rows(journal)))
        entered[index].set()
        if not release[index].wait(10):
            raise TimeoutError
        return ModelReply(200, _body(_RESPONSE))

    journal = _journal(tmp_path, send, limit=2)
    assert journal.path.read_bytes() == b""
    with ThreadPoolExecutor(max_workers=2) as workers:
        try:
            first = workers.submit(journal.exchange, _CHAT, _body(_PROMPT))
            assert entered[0].wait(5)
            second = workers.submit(journal.exchange, _CHAT, _body(_PROMPT))
            assert entered[1].wait(5)
            denied = journal.exchange(_CHAT, _body(_PROMPT))
            assert denied.status == 429 and _PRIVATE.encode() not in denied.body
            release[1].set()
            assert second.result(timeout=5).body == _body(_RESPONSE)
            assert [row["phase"] for row in _rows(journal)] == ["pending", "response", "rejected"]
        finally:
            for event in release:
                event.set()
        assert first.result(timeout=5).status == 200

    assert len(snapshots) == 2
    for number, (path, request, pending) in enumerate(snapshots, 1):
        assert path == _CHAT and request == {**_PROMPT, "model": "forwarded", "max_tokens": 8}
        assert [r["sequence"] for r in pending] == list(range(1, number + 1))
        assert all(r["phase"] == "pending" and r["attempt_id"] == journal.attempt for r in pending)
    a, b, denied_row = _rows(journal)
    for row in (a, b):
        assert row["started_ms"] <= row["ended_ms"]
        assert row["requested_model"] == "client" and row["forwarded_model"] == "forwarded"
        assert row["returned_model"] == "pinned-alias" and row["model_state"] == "matched"
        assert row["complete"] and row["reason"] == "ok"
    assert denied_row["reason"] == "request_limit" and denied_row["forwarded_model"] is None
    summary = _seal(journal)
    assert summary["reserved"] == summary["responses"] == summary["verified"] == 2
    assert summary["rejected"] == 1 and not summary["all_matched"]
    assert summary["usage_complete"] and summary["usage"]["total_tokens"] == {"reported": 14, "missing": 0}


@pytest.mark.parametrize(
    ("path", "protocol", "field", "asked", "expected", "reply"),
    [
        (_CHAT, "chat", "max_tokens", 1000, 8, _RESPONSE),
        (_CHAT, "chat", "max_completion_tokens", 4, 4, _RESPONSE),
        ("/v1/responses", "responses", "max_output_tokens", 51, 8, {"status": "completed", "output": []}),
        ("/v1/messages", "messages", "max_tokens", 4, 4, {"type": "message", "stop_reason": "end_turn"}),
    ],
)
def test_only_protocol_specific_limit_is_forwarded(tmp_path, path, protocol, field, asked, expected, reply):
    send = Mock(return_value=ModelReply(200, _body(dict(reply, model="pinned-alias"))))
    journal = _journal(tmp_path, send, protocol=protocol)
    assert journal.exchange(path, _body({**_PROMPT, field: asked})).status == 200
    sent_path, raw = send.call_args.args
    assert sent_path == path and json.loads(raw) == {**_PROMPT, "model": "forwarded", field: expected}
    [row] = _rows(journal)
    assert row["output_limit"] == expected
    assert _seal(journal)["all_matched"]


def test_invalid_traffic_is_recorded_but_never_consumes_valid_budget(tmp_path):
    send = Mock(return_value=ModelReply(200, _body(_RESPONSE)))
    journal = _journal(tmp_path, send)
    invalid = [
        ("/v1/responses", _body(_PROMPT), "route"),
        (f"/{_PRIVATE}", _body(_PROMPT), "route"),
        (_CHAT, _body(dict(_PROMPT, model=_PRIVATE)), "model"),
        (_CHAT, b'{"model":"client","model":"client"}', "invalid_request"),
        (_CHAT, b'{"model":"client","n":NaN}', "invalid_request"),
        (_CHAT, b"\xff", "invalid_request"),
    ]
    for change in (
        {"stream": 1},
        {"n": True},
        {"n": 2},
        {"max_tokens": 0},
        {"max_tokens": True},
        {"max_tokens": 3, "max_completion_tokens": 4},
    ):
        invalid.append((_CHAT, _body({**_PROMPT, **change}), "invalid_request"))
    for path, body, _ in invalid:
        reply = journal.exchange(path, body)
        assert reply.status == 400 and _PRIVATE.encode() not in reply.body
    send.assert_not_called()
    assert [r["reason"] for r in _rows(journal)] == [reason for _, _, reason in invalid]
    assert journal.exchange(_CHAT, _body(_PROMPT)).status == 200
    send.assert_called_once()
    summary = _seal(journal)
    assert summary["reserved"] == 1 and summary["rejected"] == len(invalid)
    assert not summary["all_matched"]


def test_rejected_overflow_is_counted_and_cannot_be_dispatched(tmp_path):
    send = Mock()
    journal = _journal(tmp_path, send)
    for _ in range(36):
        journal.exchange(_CHAT, b"")
    assert journal.exchange(_CHAT, _body(_PROMPT)).status == 429
    send.assert_not_called()
    summary = _seal(journal)
    assert summary["reserved"] == 0 and summary["rejected"] == 37
    assert summary["overflow"] > 0 and summary["rows"] + summary["overflow"] == 37
    assert not summary["all_matched"] and not summary["usage_complete"]


def test_size_limits_apply_before_and_after_forwarding(tmp_path, monkeypatch):
    send = Mock(return_value=ModelReply(200, _body(_RESPONSE)))
    journal = _journal(tmp_path, send)
    raw = _body(_PROMPT)
    with monkeypatch.context() as patch:
        patch.setattr(receipts, "MAX_BODY", len(raw))
        assert journal.exchange(_CHAT, raw + b" ").status == 400
        # Adding the route's mandatory output limit also takes this body over the cap.
        assert journal.exchange(_CHAT, raw).status == 400
    send.assert_not_called()
    monkeypatch.setattr(receipts, "MAX_RESPONSE", len(_body(_RESPONSE)) - 1)
    reply = journal.exchange(_CHAT, raw)
    assert reply.status == 502 and _PRIVATE.encode() not in reply.body
    assert _rows(journal)[-1]["reason"] == "invalid_response"
    assert _seal(journal)["verified"] == 0


def test_completed_sse_uses_the_one_trailing_usage_record(tmp_path):
    streamed = [
        {"model": "pinned-alias", "choices": [{"delta": {"content": _PRIVATE}}]},
        {"choices": [{"delta": {}, "finish_reason": "stop"}]},
        {"choices": [], "usage": _USAGE},
    ]
    data = b"".join(b"data: " + _body(chunk) + b"\n\n" for chunk in streamed) + b"data: [DONE]\n\n"
    send = Mock(return_value=ModelReply(200, data, streamed=True))
    journal = _journal(tmp_path, send)
    assert journal.exchange(_CHAT, _body(dict(_PROMPT, stream=True))) == send.return_value
    summary = _seal(journal)
    assert summary["all_matched"] and summary["usage_complete"]
    assert summary["usage"]["total_tokens"] == {"reported": 7, "missing": 0}


@pytest.mark.parametrize(
    ("reply", "reason", "state"),
    [
        (ModelReply(200, _body(dict(_RESPONSE, model=_PRIVATE))), "response_model", "mismatch"),
        (
            ModelReply(200, _body({k: v for k, v in _RESPONSE.items() if k != "model"})),
            "response_model",
            "missing",
        ),
        (ModelReply(200, _body(dict(_RESPONSE, model=True))), "response_model", "ambiguous"),
        (ModelReply(200, _body(_RESPONSE), True), "invalid_response", "missing"),
        (ModelReply(200, b"bad-json"), "incomplete_response", "missing"),
        (ModelReply(302, _body(_RESPONSE)), "http_error", "missing"),
        (ModelReply(401, _body(_RESPONSE)), "http_error", "missing"),
        (ModelReply(503, _body(_RESPONSE)), "http_error", "missing"),
    ],
)
def test_wrong_or_incomplete_response_is_never_relayed(tmp_path, reply, reason, state):
    send = Mock(return_value=reply)
    journal = _journal(tmp_path, send)
    failure = journal.exchange(_CHAT, _body(_PROMPT))
    assert failure.status == 502 and _PRIVATE.encode() not in failure.body
    send.assert_called_once()
    [row] = _rows(journal)
    assert row["model_state"] == state and row["returned_model"] is None
    assert row["reason"] == reason and row["http_status"] == reply.status and row["relay_status"] == 502
    summary = _seal(journal)
    assert summary["responses"] == 1 and summary["verified"] == summary["unknown"] == 0
    assert not summary["all_matched"]


@pytest.mark.parametrize(
    "failure",
    [
        "output_limit",
        "incomplete_response",
        "transport_error",
        "response_model",
        "http_error",
        "missing_usage",
    ],
)
def test_prior_failure_stops_sdk_retries_even_with_spare_slots(tmp_path, failure):
    from probebox.receipt_audit import audit_journal

    event = b"data: " + _body(_RESPONSE) + b"\n\n"
    reply = {
        "output_limit": ModelReply(200, _body(_RESPONSE)),
        "incomplete_response": ModelReply(200, event, True),
        "transport_error": TimeoutError(_PRIVATE),
        "response_model": ModelReply(200, _body(dict(_RESPONSE, model=_PRIVATE))),
        "http_error": ModelReply(503, _PRIVATE.encode()),
        "missing_usage": ModelReply(200, _body(dict(_RESPONSE, usage=None))),
    }[failure]
    send = Mock(side_effect=[reply])
    journal = _journal(tmp_path, send, limit=3)
    change = {"output_limit": {"max_tokens": 2}, "incomplete_response": {"stream": True}}.get(failure, {})
    answer = journal.exchange(_CHAT, _body({**_PROMPT, **change}))
    assert answer.status == (200 if failure == "missing_usage" else 502)
    assert journal.exchange(_CHAT, _body(_PROMPT)).status == 409
    send.assert_called_once()
    first, retry = _rows(journal)
    assert first["reason"] == ("ok" if failure == "missing_usage" else failure)
    assert retry["phase"] == "rejected" and retry["reason"] == "attempt_blocked"
    summary = _seal(journal)
    assert summary["reserved"] == summary["rejected"] == 1
    assert summary["unknown"] == int(failure == "transport_error")
    assert not audit_journal(
        journal.path.read_bytes(), summary, route=journal.route, attempt=journal.attempt, source="fixture"
    )


def test_unreported_usage_is_never_zero_even_on_an_otherwise_verified_route(tmp_path):
    zero = dict(_RESPONSE, usage={"prompt_tokens": 0, "completion_tokens": 0})
    absent = {k: v for k, v in _RESPONSE.items() if k != "usage"}
    send = Mock(side_effect=[ModelReply(200, _body(obj)) for obj in (zero, absent)])
    journal = _journal(tmp_path, send, limit=2)
    for _ in range(2):
        assert journal.exchange(_CHAT, _body(_PROMPT)).status == 200
    summary = _seal(journal)
    assert summary["all_matched"] and not summary["usage_complete"]
    for key in ("input_tokens", "output_tokens", "total_tokens"):
        assert [row[key] for row in _rows(journal)] == [0, None]
        assert summary["usage"][key] == {"reported": 0, "missing": 1}


def test_transport_error_is_unknown_without_retries_disclosure_or_budget_refund(tmp_path, capsys):
    send = Mock(side_effect=TimeoutError(_PRIVATE))
    journal = _journal(tmp_path, send)
    reply = journal.exchange(_CHAT, _body(_PROMPT))
    assert reply.status == 502 and _PRIVATE.encode() not in reply.body
    assert journal.exchange(_CHAT, _body(_PROMPT)).status == 429
    send.assert_called_once()
    unknown, _ = _rows(journal)
    assert unknown["phase"] == "unknown" and unknown["reason"] == "transport_error"
    assert unknown["http_status"] is None and not unknown["complete"]
    summary = _seal(journal)
    assert summary["unknown"] == summary["reserved"] == 1 and summary["responses"] == 0
    assert summary["usage"]["total_tokens"] == {"reported": None, "missing": 1}
    assert _PRIVATE not in str(capsys.readouterr())


def test_late_completion_cannot_rewrite_a_sealed_pending_reservation(tmp_path):
    entered, release = threading.Event(), threading.Event()

    def send(*_):
        entered.set()
        release.wait(10)
        return ModelReply(200, _body(_RESPONSE))

    journal = _journal(tmp_path, send)
    with ThreadPoolExecutor(max_workers=1) as workers:
        pending = workers.submit(journal.exchange, _CHAT, _body(_PROMPT))
        try:
            assert entered.wait(5)
            summary = _seal(journal)
            assert summary["unknown"] == summary["reserved"] == 1 and summary["verified"] == 0
            trace = journal.path.read_bytes()
        finally:
            release.set()
        pending.result(timeout=5)
    assert journal.path.read_bytes() == trace and _rows(journal)[0]["phase"] == "pending"
    assert journal.exchange(_CHAT, _body(_PROMPT)).status == 503
    with pytest.raises(RuntimeError):
        journal.seal()


def test_empty_attempt_is_not_success_and_the_directory_is_not_reused(tmp_path):
    journal = _journal(tmp_path, Mock())
    empty = _seal(journal)
    assert empty["rows"] == empty["reserved"] == empty["verified"] == 0
    assert not empty["all_matched"] and not empty["usage_complete"]
    with pytest.raises(FileExistsError):
        _journal(tmp_path, Mock())


def test_tampering_stops_sealing_and_further_dispatch(tmp_path):
    send = Mock(return_value=ModelReply(200, _body(_RESPONSE)))
    journal = _journal(tmp_path, send, limit=2)
    journal.exchange(_CHAT, _body(_PROMPT))
    journal.path.write_bytes(b"")
    with pytest.raises(ValueError, match="changed"):
        journal.seal()
    assert not journal.path.with_name("receipt.json").exists()
    assert journal.exchange(_CHAT, _body(_PROMPT)).status == 503
    send.assert_called_once()


@pytest.mark.parametrize("fail_at", ["reservation", "completion"])
def test_write_failure_never_permits_a_later_clean_seal(tmp_path, monkeypatch, fail_at):
    send = Mock(return_value=ModelReply(200, _body(_RESPONSE)))
    journal = _journal(tmp_path, send, limit=2)
    write = receipts.atomic_write

    def fail_once(path, text):
        if fail_at == "reservation" or json.loads(text)["phase"] == "response":
            raise OSError("simulated write failure")
        write(path, text)

    with monkeypatch.context() as patch:
        patch.setattr(receipts, "atomic_write", fail_once)
        with pytest.raises(OSError):
            journal.exchange(_CHAT, _body(_PROMPT))
    assert send.call_count == (0 if fail_at == "reservation" else 1)
    assert journal.exchange(_CHAT, _body(_PROMPT)).status == 503
    with pytest.raises(RuntimeError):
        journal.seal()
    assert not journal.path.with_name("receipt.json").exists()


def test_streaming_chat_requests_terminal_usage_even_when_client_omits_or_disables_it(tmp_path):
    event = b"data: " + _body(_RESPONSE) + b"\n\ndata: [DONE]\n\n"
    send = Mock(return_value=ModelReply(200, event, True))
    journal = _journal(tmp_path, send, limit=2)
    for changes in ({}, {"stream_options": {"include_usage": False}}):
        assert journal.exchange(_CHAT, _body(dict(_PROMPT, stream=True, **changes))).status == 200
        sent = json.loads(send.call_args.args[1])
        assert sent["stream_options"] == {"include_usage": True}
    assert journal.exchange(_CHAT, _body(dict(_PROMPT, stream=True, stream_options=[]))).status == 400
    assert _seal(journal)["usage_complete"]
