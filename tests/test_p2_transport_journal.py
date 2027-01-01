"""A failed transport can help diagnosis without proving delivery or settling a bill."""

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import Mock

import pytest

from probebox.receipt_audit import audit_journal
from probebox.receipt_transport import TransportFailure
from probebox.request_receipts import MAX_RESPONSE, ModelReply, ModelRoute, RequestJournal

_PATH = "/v1/responses"
_ROUTE = ModelRoute("responses", "client", "relay", ("pinned",), 5, 20)
_PRIVATE = "https://operator.invalid/never-record-secret"
_REQUEST = {"model": "client", "input": _PRIVATE, "stream": True, "max_output_tokens": 7}
_BODY = json.dumps(_REQUEST).encode()
_USAGE = {"input_tokens": 5, "output_tokens": 7, "total_tokens": 12}


def _sse(event="response.completed", **changes):
    response = {"model": "pinned", "id": _PRIVATE, "usage": _USAGE, "status": "completed", **changes}
    return b"data: " + json.dumps({"type": event, "response": response}).encode() + b"\r\n\r\n"


def _interrupted(partial, **changes):
    options = dict(upstream_status=200, body_started=True, partial=partial, streamed=True)
    return TransportFailure("body", "truncated", **(options | changes))


def _audit(journal, raw, receipt):
    return audit_journal(raw, receipt, route=journal.route, attempt=journal.attempt, source="fixture")


def _failed(tmp_path, error, request=_REQUEST):
    send = Mock(side_effect=error)
    journal = RequestJournal(tmp_path / "attempt", _ROUTE, send, source="fixture")
    reply = journal.exchange(_PATH, json.dumps(request).encode())
    assert reply.status == 502
    send.assert_called_once()
    receipt = journal.seal()
    raw = journal.path.read_bytes()
    assert _PRIVATE.encode() not in raw + journal.path.with_name("receipt.json").read_bytes() + reply.body
    row = json.loads(raw)
    assert row["phase"] == "unknown" and row["reason"] == "transport_error"
    assert row["http_status"] is None and row["relay_status"] == 502
    assert not row["complete"] and row["model_state"] == "missing"
    assert row["stop_reason"] is row["returned_model"] is None and all(row[k] is None for k in _USAGE)
    assert receipt["reserved"] == receipt["unknown"] == 1
    assert receipt["responses"] == receipt["verified"] == 0 and not receipt["usage_complete"]
    assert all(receipt["usage"][key] == {"reported": None, "missing": 1} for key in _USAGE)
    assert _audit(journal, raw, receipt) is False
    return journal, row, receipt


@pytest.mark.parametrize(
    "stage,cause,status,started",
    [
        ("connect", "timeout", None, False),
        ("send", "io", None, False),
        ("headers", "disconnected", None, False),
        ("headers", "protocol", None, False),
        ("body", "deadline", 200, False),
        ("body", "truncated", 200, True),
    ],
)
def test_failure_location_and_upstream_header_are_separate_from_relay_status(
    tmp_path, stage, cause, status, started
):
    error = TransportFailure(stage, cause, upstream_status=status, body_started=started)
    error.add_note(_PRIVATE)
    error.observed_usage = _USAGE  # The transport cannot supply its own decoded usage.
    _, row, _ = _failed(tmp_path, error)
    assert row["transport"] == {
        "stage": stage,
        "cause": cause,
        "upstream_status": status,
        "body_started": started,
        "observed_usage": None,
    }


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError(_PRIVATE),
        TransportFailure(_PRIVATE, "io"),
        TransportFailure("send", _PRIVATE),
        TransportFailure("body", "io", upstream_status=403),
        TransportFailure("connect", "timeout", upstream_status=200),
        TransportFailure("headers", "protocol", body_started=True),
        TransportFailure("connect", "disconnected", partial=_PRIVATE.encode()),
        _interrupted(_sse(), body_started=False),
        _interrupted(_sse(), streamed=1),
        _interrupted(_PRIVATE),
    ],
)
def test_unstructured_or_invalid_error_retains_original_unknown_contract(tmp_path, error):
    _, row, _ = _failed(tmp_path, error)
    assert "transport" not in row


@pytest.mark.parametrize(
    "partial",
    [
        _sse()[:-2],
        _sse() + b"data: incomplete",
        _sse() + _sse(),
        _sse(event="response.incomplete", status="incomplete"),
        _sse(usage=dict(_USAGE, total_tokens=0)),
        _sse(usage=dict(_USAGE, output_tokens=True)),
        _sse(usage={"total_tokens": 12}),
        _sse(usage={"input_tokens": 5, "output_tokens": 8}),
        _sse(model="wrong"),
        _sse(model=None),
        _sse("response.created", status="in_progress", model="other") + _sse(),
        _sse().replace(b'"input_tokens": 5', b'"input_tokens": 9, "input_tokens": 5'),
        _sse() + b"\xff",
    ],
)
def test_unsettled_streams_cannot_supply_even_diagnostic_totals(tmp_path, partial):
    _, row, _ = _failed(tmp_path, _interrupted(partial))
    assert row["transport"]["observed_usage"] is None


def test_oversize_stream_is_not_scanned_for_terminal_frames(tmp_path):
    partial = b":" + b"x" * MAX_RESPONSE + b"\n\n" + _sse()
    _, row, _ = _failed(tmp_path, _interrupted(partial))
    assert row["transport"]["observed_usage"] is None


@pytest.mark.parametrize("streamed,requested", [(False, True), (True, False)])
def test_diagnostic_totals_require_a_stream_in_both_directions(tmp_path, streamed, requested):
    _, row, _ = _failed(tmp_path, _interrupted(_sse(), streamed=streamed), dict(_REQUEST, stream=requested))
    assert row["transport"]["observed_usage"] is None


def test_complete_sse_before_failed_http_framing_is_diagnostic_only_and_stops_future_calls(tmp_path):
    error = _interrupted(_sse() + b"data: [DONE]\n\n")
    assert _PRIVATE not in repr(error)
    send = Mock(side_effect=[ModelReply(200, _sse(), True), error])
    journal = RequestJournal(tmp_path / "attempt", _ROUTE, send, source="fixture")
    assert [journal.exchange(_PATH, _BODY).status for _ in range(3)] == [200, 502, 409]
    assert send.call_count == 2
    receipt = journal.seal()
    raw = journal.path.read_bytes()
    assert _audit(journal, raw, receipt) is False
    first, failure, blocked = map(json.loads, raw.splitlines())
    assert "transport" not in first and "transport" not in blocked
    assert blocked["reason"] == "attempt_blocked"
    assert failure["transport"]["observed_usage"] == _USAGE
    assert receipt["verified"] == receipt["unknown"] == receipt["rejected"] == 1
    assert receipt["usage"]["total_tokens"] == {"reported": 12, "missing": 1}
    assert not receipt["usage_complete"] and _PRIVATE.encode() not in raw
    for other in (first, blocked):
        other["transport"] = failure["transport"]
        changed = b"".join(json.dumps(x).encode() + b"\n" for x in (first, failure, blocked))
        with pytest.raises(ValueError):
            _audit(journal, changed, dict(receipt, trace_sha256=hashlib.sha256(changed).hexdigest()))
        del other["transport"]


def test_local_502_cannot_be_confused_with_a_real_502(tmp_path):
    send = Mock(return_value=ModelReply(502, _PRIVATE.encode()))
    journal = RequestJournal(tmp_path / "attempt", _ROUTE, send, source="fixture")
    reply = journal.exchange(_PATH, _BODY)
    receipt = journal.seal()
    raw = journal.path.read_bytes()
    assert _audit(journal, raw, receipt) is False
    row = json.loads(raw)
    assert row["http_status"] == row["relay_status"] == reply.status == 502
    assert row["reason"] == "http_error" and "transport" not in row
    assert _PRIVATE.encode() not in raw + reply.body


def test_recomputed_digest_cannot_hide_an_inconsistent_diagnostic(tmp_path):
    journal, row, receipt = _failed(tmp_path, _interrupted(_sse()))
    diagnostic = row["transport"]
    for edit in [
        {"stage": "headers"},
        {"cause": _PRIVATE},
        {"upstream_status": 200.0},
        {"body_started": 1},
        {"body_started": False},
        {"partial": _PRIVATE},
        {"observed_usage": dict(_USAGE, total_tokens=1)},
        {"observed_usage": dict(_USAGE, output_tokens=8, total_tokens=13)},
        {"observed_usage": dict(_USAGE, output_tokens=False, total_tokens=5)},
        {"observed_usage": dict(_USAGE, extra=_PRIVATE)},
        {"observed_usage": {"total_tokens": 12}},
    ]:
        changed = json.dumps(dict(row, transport=diagnostic | edit)).encode() + b"\n"
        with pytest.raises(ValueError):
            _audit(journal, changed, dict(receipt, trace_sha256=hashlib.sha256(changed).hexdigest()))


def test_reversed_completions_are_attributed_to_their_own_reservations(tmp_path):
    begun, release = Event(), Event()

    def send(_path, body):
        if json.loads(body).get("stream"):
            begun.set()
            assert release.wait(5)
            raise _interrupted(_sse())
        raise TransportFailure("connect", "timeout")

    journal = RequestJournal(tmp_path / "attempt", _ROUTE, send, source="fixture")
    with ThreadPoolExecutor(max_workers=1) as executor:
        first = executor.submit(journal.exchange, _PATH, _BODY)
        try:
            assert begun.wait(5)
            assert journal.exchange(_PATH, b'{"model":"client"}').status == 502
        finally:
            release.set()
        assert first.result(timeout=5).status == 502
    receipt = journal.seal()
    raw = journal.path.read_bytes()
    assert _audit(journal, raw, receipt) is False and receipt["unknown"] == 2
    a, b = map(json.loads, raw.splitlines())
    assert a["transport"]["observed_usage"] == _USAGE and b["transport"]["stage"] == "connect"
    a["transport"], b["transport"] = b["transport"], a["transport"]
    changed = b"".join(json.dumps(row).encode() + b"\n" for row in (a, b))
    with pytest.raises(ValueError):
        _audit(journal, changed, dict(receipt, trace_sha256=hashlib.sha256(changed).hexdigest()))
