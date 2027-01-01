"""Correlate independent request observations under concurrency and upstream interruption."""

from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from unittest.mock import Mock

import pytest

from probebox.receipt_audit import audit_journal
from probebox.request_receipts import ModelReply, ModelRoute, RequestJournal, observation_digest

_ROUTE = ModelRoute("responses", "client", "pinned", ("pinned",), 4, 1400)
_PATH = "/v1/responses"


@pytest.fixture
def check(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts/benchmarks"))
    from isolated import check

    return check


def _body(review: bool) -> bytes:
    return json.dumps({"model": "client", "review": review, "input": "private-content"}).encode()


def _response(inputs: int, *, cut=False) -> ModelReply:
    obj = {
        "status": "incomplete" if cut else "completed",
        "model": "pinned",
        "usage": {"input_tokens": inputs, "output_tokens": 1400 if cut else 1},
    }
    if cut:
        obj["incomplete_details"] = {"reason": "max_output_tokens"}
    return ModelReply(200, json.dumps(obj).encode())


def _journal(tmp_path, send):
    frames = []

    def observe(body):
        obj = json.loads(body)
        assert obj["model"] == "pinned" and obj["max_output_tokens"] == 1400
        frames.append({"review_schema": obj["review"]})
        return frames[-1]

    journal = RequestJournal(tmp_path / "run", _ROUTE, send, source="upstream", observe=observe)
    return journal, {
        "task": "authorized_handoff",
        "observation_binding": "sha256-v1",
        "handoff_requests": frames,
    }


def _audit(journal):
    receipt = journal.seal()
    raw = journal.path.read_bytes()
    assert b"private-content" not in raw
    audited = audit_journal(raw, receipt, route=_ROUTE, source="upstream", attempt=journal.attempt)
    assert audited is receipt["all_matched"]
    return receipt, raw, [json.loads(line) for line in raw.splitlines()]


def test_same_millisecond_and_reverse_completion_cannot_swap_review_tokens(check, tmp_path, monkeypatch):
    monkeypatch.setattr("probebox.request_receipts.monotonic_ns", lambda: 10**9)
    first_sent, release = Event(), Event()

    def send(path, body):
        if json.loads(body)["review"]:
            return _response(47)
        first_sent.set()
        assert release.wait(5)
        return _response(13)

    journal, record = _journal(tmp_path, send)
    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(journal.exchange, _PATH, _body(False))
        assert first_sent.wait(5)
        try:
            b = pool.submit(journal.exchange, _PATH, _body(True))
            assert b.result(timeout=3).status == 200
            persisted = list(map(json.loads, journal.path.read_bytes().splitlines()))
            assert [r["phase"] for r in persisted] == ["pending", "response"]
        finally:
            release.set()
        assert a.result(timeout=3).status == 200

    _, raw, rows = _audit(journal)
    assert [r["started_ms"] for r in rows] == [0, 0]
    assert [r["observation_sha256"] for r in rows] == [
        observation_digest(f) for f in record["handoff_requests"]
    ]
    assert [r["total_tokens"] for r in rows] == [14, 48]
    assert check.request_breakdown(record, raw)["review_schema_tokens"] == 48
    record["handoff_requests"].reverse()
    with pytest.raises(ValueError, match="observation"):
        check.request_breakdown(record, raw)


@pytest.mark.parametrize("review", [True, False])
def test_interruption_preserves_cost_and_excludes_blocked_callbacks(check, tmp_path, review):
    send = Mock(return_value=_response(73, cut=True))
    journal, record = _journal(tmp_path, send)
    assert journal.exchange(_PATH, _body(review)).status == 502
    assert journal.exchange(_PATH, _body(not review)).status == 409
    send.assert_called_once()
    receipt, raw, rows = _audit(journal)
    assert len(record["handoff_requests"]) == 1
    assert receipt["usage"]["total_tokens"]["reported"] == 1473
    assert not receipt["all_matched"] and "observation_sha256" not in rows[1]
    assert check.request_breakdown(record, raw) == {
        "review_schema_requests": int(review),
        "task_requests": int(not review),
        "review_schema_tokens": 1473 if review else None,
        "output_limit_stops": {"review": int(review), "task": int(not review)},
        "blocked_callbacks": 1,
    }


def test_unknown_and_pending_reviews_do_not_look_free(check, tmp_path):
    sent, release = Event(), Event()

    def send(*_):
        sent.set()
        assert release.wait(5)
        return _response(47)

    journal, record = _journal(tmp_path, send)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(journal.exchange, _PATH, _body(True))
        assert sent.wait(5)
        try:
            receipt, raw, rows = _audit(journal)
            assert rows[0]["phase"] == "pending" and receipt["unknown"] == 1
            assert check.request_breakdown(record, raw)["review_schema_tokens"] is None
        finally:
            release.set()
        future.result(timeout=2)
    assert raw == journal.path.read_bytes()


@pytest.mark.parametrize("fault", ["missing", "bad_text", "not_text", "rejected"])
def test_receipt_rejects_partial_and_invalid_observation_digests(tmp_path, fault):
    journal, _ = _journal(tmp_path, Mock(side_effect=[_response(13), _response(73, cut=True)]))
    for review in (False, True, False):
        journal.exchange(_PATH, _body(review))
    receipt, _, rows = _audit(journal)
    if fault == "missing":
        del rows[0]["observation_sha256"]
    elif fault == "rejected":
        rows[2]["observation_sha256"] = "f" * 64
    else:
        rows[0]["observation_sha256"] = "z" * 64 if fault == "bad_text" else None
    raw = b"".join(json.dumps(r).encode() + b"\n" for r in rows)
    receipt["trace_sha256"] = hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError):
        audit_journal(raw, receipt, route=_ROUTE, source="upstream", attempt=journal.attempt)
