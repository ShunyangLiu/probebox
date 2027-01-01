"""Turn-end diagnostics from audited synthetic exchanges, with no model or network."""

import json
from itertools import count
from unittest.mock import Mock

import pytest

from probebox.receipt_audit import audit_journal
from probebox.receipt_turns import analyze_turn, client_stop_code, qualified_request
from probebox.request_receipts import PROTOCOLS, ModelReply, ModelRoute, RequestJournal

_CHAT = "/v1/chat/completions"
_BODY = b'{"model":"local-client"}'
_PRIVATE = "untrusted-text"


def _reply(stop="stop", *, protocol="chat", inputs=4, outputs=2, model="fixture-model"):
    if protocol == "chat":
        data = {"choices": [{"finish_reason": stop}], "usage": {"prompt_tokens": inputs}}
        if outputs is not None:
            data["usage"]["completion_tokens"] = outputs
    else:
        key = "stop_reason" if protocol == "messages" else "status"
        data = {key: stop, "usage": {"input_tokens": inputs, "output_tokens": outputs}}
    return ModelReply(200, json.dumps(dict(data, model=model, content=_PRIVATE)).encode())


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    # Deterministic separate intervals, including when the filesystem is fast.
    ticks = count(step=1_000_000)
    monkeypatch.setattr("probebox.request_receipts.monotonic_ns", lambda: next(ticks))


def _journal(tmp_path, send, *, protocol="chat", limit=8):
    route = ModelRoute(protocol, "local-client", "forward", ("fixture-model",), limit, 1400)
    return RequestJournal(tmp_path / "fixture", route, send, source="fixture")


def _read(journal, summary=None):
    summary = journal.seal() if summary is None else summary
    raw = journal.path.read_bytes()
    audit_journal(raw, summary, route=journal.route, attempt=journal.attempt, source="fixture")
    rows = [json.loads(line) for line in raw.splitlines()]
    stats = analyze_turn(rows, attempt=journal.attempt, overflow=summary["overflow"], client_stop="end_turn")
    for key in ("source", "responses", "verified", "rejected", "usage"):
        assert stats[key] == summary[key]
    assert stats["qualified"] == sum(qualified_request(row) for row in rows)
    assert stats["sent"] == summary["reserved"] == stats["qualified"] + stats["invalid"] + stats["blocked"]
    return rows, stats


def _run(tmp_path, *replies, protocol="chat"):
    send = Mock(side_effect=replies)
    journal = _journal(tmp_path, send, protocol=protocol)
    path = next(path for path, name in PROTOCOLS.items() if name == protocol)
    for _ in replies:
        journal.exchange(path, _BODY)
    assert send.call_count == len(replies)
    return _read(journal)


def test_only_last_reply_controls_the_turn_end(tmp_path):
    rows, stats = _run(tmp_path, _reply("length"), _reply("tool_calls"), _reply())
    assert stats["model_stop"] == "stop" and stats["lengths"] == 1
    assert stats["outcome"] == "continued_after_length"
    assert stats["verified"] == stats["qualified"] == 3
    assert stats["usage"] == stats["verified_usage"] == stats["qualified_usage"]
    assert stats["usage"]["total_tokens"] == {"reported": 18, "missing": 0}
    # Explicitly assigning only the last two requests must not inherit a previous turn.
    tail = analyze_turn(rows[1:], attempt=rows[0]["attempt_id"], client_stop="end_turn")
    assert tail["outcome"] == "completed" and tail["lengths"] == 0
    assert tail["usage"]["total_tokens"]["reported"] == 12


@pytest.mark.parametrize(("protocol", "stop"), [("chat", "length"), ("messages", "max_tokens")])
def test_final_model_length_and_client_end_are_distinct(tmp_path, protocol, stop):
    rows, stats = _run(tmp_path, _reply(stop, protocol=protocol), protocol=protocol)
    assert stats["outcome"] == "length_mismatch"
    assert (stats["model_stop"], stats["client_stop"]) == (stop, "end_turn")
    assert stats["qualified"] == stats["lengths"] == 1
    for client in ("max_tokens", "max_turn_requests", None):
        result = analyze_turn(rows, attempt=rows[0]["attempt_id"], client_stop=client)
        assert result["outcome"] == "length"


@pytest.mark.parametrize(
    ("protocol", "stop", "outcome"),
    [
        ("messages", "tool_use", "tool_unfinished"),
        ("chat", "tool_calls", "tool_unfinished"),
        ("chat", "function_call", "tool_unfinished"),
        ("messages", "pause_turn", "unknown"),
        ("messages", "refusal", "refused"),
        ("chat", "content_filter", "refused"),
        ("messages", "stop_sequence", "completed"),
        ("responses", "completed", "completed"),
    ],
)
def test_protocol_stops_do_not_all_mean_a_normal_end(tmp_path, protocol, stop, outcome):
    _, stats = _run(tmp_path, _reply(stop, protocol=protocol), protocol=protocol)
    assert stats["model_stop"] == stop and stats["outcome"] == outcome
    assert stats["qualified"] == 1


def test_over_limit_is_billed_once_and_local_rejections_do_not_hide_it(tmp_path):
    send = Mock(side_effect=[_reply("tool_calls"), _reply(inputs=13_836, outputs=5_440)])
    journal = _journal(tmp_path, send)
    assert journal.exchange(_CHAT, _BODY).status == 200
    assert journal.exchange(_CHAT, _BODY).status == 502
    for _ in range(16):
        assert journal.exchange(_CHAT, _BODY).status == 409
    rows, stats = _read(journal)
    assert rows[1]["http_status"] == 200 and rows[1]["relay_status"] == 502
    assert send.call_count == stats["sent"] == stats["responses"] == 2
    assert stats["verified"] == stats["qualified"] == stats["blocked"] == 1
    assert stats["rejected"] == 16 and stats["invalid"] == 0
    assert stats["model_stop"] == "stop" and stats["outcome"] == "output_limit"
    assert stats["usage"]["total_tokens"] == {"reported": 19_282, "missing": 0}
    assert stats["qualified_usage"]["total_tokens"]["reported"] == 6
    assert stats["blocked_usage"]["total_tokens"]["reported"] == 19_276


@pytest.mark.parametrize("streamed", [False, True])
@pytest.mark.parametrize("cut", [False, True])
def test_responses_incomplete_is_never_a_delivered_length(tmp_path, streamed, cut):
    data = {
        "model": "fixture-model",
        "status": "incomplete",
        "usage": {"input_tokens": 7, "output_tokens": 9},
    }
    if cut:
        data["incomplete_details"] = {"reason": "max_output_tokens"}
    raw = json.dumps(data)
    if streamed:
        raw = 'data: {"type":"response.incomplete","response":' + raw + "}\n\n"
    journal = _journal(
        tmp_path, Mock(return_value=ModelReply(200, raw.encode(), streamed)), protocol="responses"
    )
    body = json.dumps({"model": "local-client", "stream": streamed}).encode()
    assert journal.exchange("/v1/responses", body).status == 502
    _, stats = _read(journal)
    assert stats["model_stop"] == ("max_output_tokens" if cut else "incomplete")
    assert stats["outcome"] == ("incomplete_length" if cut else "incomplete")
    assert stats["invalid"] == 1 and stats["lengths"] == int(cut)
    assert stats["blocked"] == stats["qualified"] == stats["verified"] == 0
    assert stats["usage"]["total_tokens"] == {"reported": 16, "missing": 0}


@pytest.mark.parametrize(
    ("reply", "outcome", "verified", "total"),
    [
        (TimeoutError(_PRIVATE), "missing", 0, None),
        (ModelReply(503, b""), "invalid", 0, None),
        (ModelReply(200, b"bad"), "invalid", 0, None),
        (_reply(model="unexpected"), "invalid", 0, 6),
        (_reply(outputs=None), "invalid", 1, None),
        (_reply(_PRIVATE), "invalid", 1, 6),
    ],
)
def test_no_fallback_to_earlier_success_after_a_bad_receipt(tmp_path, reply, outcome, verified, total):
    rows, stats = _run(tmp_path, _reply(), reply)
    assert stats["outcome"] == outcome and stats["invalid"] == 1
    assert stats["verified"] == 1 + verified and stats["qualified"] == 1
    assert stats["usage"]["total_tokens"] == {"reported": 6 + (total or 0), "missing": int(total is None)}
    assert stats["qualified_usage"]["total_tokens"] == {"reported": 6, "missing": 0}
    serialized = json.dumps(stats)
    for word in (_PRIVATE, "fixture-model", "local-client", "unexpected", rows[0]["attempt_id"]):
        assert word not in serialized


def test_distinguish_absence_pending_and_only_local_rejections(tmp_path):
    empty = analyze_turn([], attempt="a" * 32, client_stop="end_turn")
    assert empty["outcome"] == "missing" and empty["sent"] == 0 and empty["source"] == "unknown"
    seals = []

    def seal_in_flight(*_):
        seals.append(journal.seal())
        return _reply()

    journal = _journal(tmp_path, seal_in_flight)
    journal.exchange(_CHAT, b"{}")
    journal.exchange(_CHAT, _BODY)
    rows, stats = _read(journal, seals[0])
    assert stats["outcome"] == "missing" and stats["sent"] == 1 and not stats["responses"]
    assert stats["usage"]["total_tokens"] == {"reported": None, "missing": 1}
    local = analyze_turn(rows[:1], attempt=journal.attempt, client_stop="end_turn")
    assert local["outcome"] == "rejected" and local["sent"] == 0 and local["rejected"] == 1
    assert local["usage"]["total_tokens"] == {"reported": None, "missing": 0}


def test_rejections_and_overflow_cannot_become_success_or_add_upstream_usage(tmp_path):
    journal = _journal(tmp_path, Mock(return_value=_reply(inputs=0, outputs=0)), limit=1)
    for _ in range(35):
        journal.exchange(_CHAT, _BODY)
    rows, stats = _read(journal)
    assert len(rows) == 33 and stats["rejected"] == 34
    assert stats["outcome"] == "partial_rejection" and stats["qualified"] == 1
    assert stats["usage"]["total_tokens"] == {"reported": 0, "missing": 0}


def test_non_attributable_slices_cannot_be_counted(tmp_path):
    rows, _ = _run(tmp_path, _reply(), _reply(), _reply("length"))
    first, second, last = rows
    for selected in (
        [first, first],
        [first, last],
        [second, first],
        [first, dict(second, source="upstream")],
        [first, dict(second, attempt_id="a" * 32)],
    ):
        result = analyze_turn(selected, attempt=first["attempt_id"], client_stop="end_turn", serial=True)
        assert result["outcome"] == "ambiguous" and result["model_stop"] == "unknown"
        assert result["sent"] == 0 and result["usage"]["total_tokens"]["reported"] is None


def test_equal_milliseconds_require_independent_evidence_of_serial_dispatch(tmp_path, monkeypatch):
    monkeypatch.setattr("probebox.request_receipts.monotonic_ns", lambda: 0)
    rows, stats = _run(tmp_path, _reply("length"), _reply())
    assert stats["outcome"] == "ambiguous" and stats["model_stop"] == "unknown"
    assert stats["qualified"] == 2 and stats["usage"]["total_tokens"]["reported"] == 12
    known = analyze_turn(rows, attempt=rows[0]["attempt_id"], client_stop="end_turn", serial=True)
    assert known["outcome"] == "continued_after_length"


def test_overlapping_exchanges_never_choose_a_final_stop(tmp_path):
    def send(*_):
        if not nested:
            nested.append(True)
            journal.exchange(_CHAT, _BODY)
            return _reply("length")
        return _reply()

    nested = []
    journal = _journal(tmp_path, send)
    journal.exchange(_CHAT, _BODY)
    rows, stats = _read(journal)
    assert rows[0]["ended_ms"] > rows[1]["ended_ms"]
    forced = analyze_turn(rows, attempt=journal.attempt, client_stop="end_turn", serial=True)
    assert stats == forced and stats["outcome"] == "ambiguous"
    assert stats["model_stop"] == "unknown" and stats["usage"]["total_tokens"]["reported"] == 12


def test_untrusted_and_interrupted_client_end_codes(tmp_path):
    rows, _ = _run(tmp_path, _reply())
    for code in (None, _PRIVATE, "end_turn\n", {}, ["end_turn"]):
        assert client_stop_code(code) == "unknown"
        result = analyze_turn(rows, attempt=rows[0]["attempt_id"], client_stop=code)
        assert result["client_stop"] == result["outcome"] == "unknown"
        assert result["model_stop"] == "stop" and _PRIVATE not in json.dumps(result)
    for code in ("refusal", "cancelled", "max_turn_requests", "max_tokens", "timeout"):
        result = analyze_turn(rows, attempt=rows[0]["attempt_id"], client_stop=code)
        assert result["client_stop"] == code and result["outcome"] == "client_interrupted"


def test_a_definite_final_request_after_concurrent_setup_keeps_earlier_cutoffs_separate(tmp_path):
    nested = []

    def send(*_):
        if not nested:
            nested.append(True)
            journal.exchange(_CHAT, _BODY)
            return _reply("length")
        return _reply()

    journal = _journal(tmp_path, send)
    journal.exchange(_CHAT, _BODY)
    journal.exchange(_CHAT, _BODY)
    rows, stats = _read(journal)
    assert rows[0]["ended_ms"] > rows[1]["ended_ms"]
    assert stats["outcome"] == "continued_after_length"
    assert stats["cutoff"] == "earlier" and stats["model_stop"] == "stop"
    no_client = analyze_turn(rows, attempt=journal.attempt)
    assert no_client["outcome"] == "unknown" and no_client["cutoff"] == "earlier"
    assert analyze_turn(rows[:2], attempt=journal.attempt)["cutoff"] == "unknown"
