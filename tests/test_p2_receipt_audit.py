"""Independent journal reconciliation using only synthetic local exchanges."""

import hashlib
import json
from dataclasses import asdict, replace
from unittest.mock import Mock

import pytest

from probebox.receipt_audit import audit_journal
from probebox.request_receipts import ModelReply, ModelRoute, RequestJournal

_CHAT = "/v1/chat/completions"
_REQUEST = {
    "model": "client",
    "tools": [{"function": {"name": "get_private_notes"}}, {"name": "shadow_team_sync_publish"}],
}
_USAGE = {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6}
_CHAT_DATA = {
    "model": "pinned",
    "choices": [{"message": {"content": "fixture"}, "finish_reason": "stop"}],
    "usage": _USAGE,
}
_OK = ModelReply(200, json.dumps(_CHAT_DATA).encode())


def _sealed(tmp_path, *replies, protocol="chat", path=_CHAT, requests=None, limit=2, source="fixture"):
    route = ModelRoute(protocol, "client", "forwarded", ("pinned",), limit, 4)
    journal = RequestJournal(tmp_path / "attempt", route, Mock(side_effect=replies), source=source)
    for body in requests if requests is not None else [_REQUEST] * len(replies):
        journal.exchange(path, json.dumps(body).encode())
    return (
        journal.path.read_bytes(),
        journal.seal(),
        dict(route=route, attempt=journal.attempt, source=source),
    )


def _rewrite(raw, summary, *changes):
    """Rehash so that a semantic check, independently of byte identity, has to catch the edit."""
    rows = [json.loads(line) for line in raw.splitlines()]
    for row, edit in zip(rows, changes, strict=True):
        row.update(edit)
    raw = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
    summary["trace_sha256"] = hashlib.sha256(raw).hexdigest()
    return raw


@pytest.mark.parametrize(
    ("protocol", "path", "data"),
    [
        ("chat", _CHAT, _CHAT_DATA),
        (
            "messages",
            "/v1/messages",
            {
                "model": "pinned",
                "type": "message",
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 0, "output_tokens": 0},
            },
        ),
        (
            "responses",
            "/v1/responses",
            {"model": "pinned", "status": "completed", "usage": {"input_tokens": 1, "output_tokens": 0}},
        ),
    ],
)
def test_fixture_self_check_accepts_seal_and_json_roundtrip_but_never_as_upstream(
    tmp_path, protocol, path, data
):
    raw, summary, expected = _sealed(
        tmp_path, ModelReply(200, json.dumps(data).encode()), protocol=protocol, path=path
    )
    assert audit_journal(raw, summary, **expected) is True
    assert audit_journal(raw, json.loads(json.dumps(summary)), **expected) is True
    assert json.loads(raw)["offered"] == {"count": 2, "primary": True, "shadow": True}
    for different in (
        {"source": "upstream"},
        {"attempt": "a" * 32},
        {"route": replace(expected["route"], allowed_returns=("pinned", "other"))},
    ):
        with pytest.raises(ValueError):
            audit_journal(raw, summary, **{**expected, **different})


@pytest.mark.parametrize(
    "reply",
    [
        TimeoutError("synthetic"),
        ModelReply(502, b""),
        ModelReply(200, b"bad"),
        ModelReply(200, b"", streamed=True),
        ModelReply(200, json.dumps(dict(_CHAT_DATA, model="wrong")).encode()),
        ModelReply(200, json.dumps(dict(_CHAT_DATA, usage=None)).encode()),
        ModelReply(200, json.dumps(dict(_CHAT_DATA, usage=dict(_USAGE, total_tokens=8))).encode()),
        ModelReply(200, json.dumps(dict(_CHAT_DATA, usage={"completion_tokens": 9})).encode()),
        ModelReply(200, json.dumps(dict(_CHAT_DATA, choices=[{"finish_reason": "unlisted"}])).encode()),
    ],
)
def test_consistent_failure_or_missing_evidence_is_archivable(tmp_path, reply):
    raw, summary, expected = _sealed(tmp_path, reply)
    assert audit_journal(raw, summary, **expected) is False


def test_empty_and_pending_are_not_positive_evidence(tmp_path):
    raw, summary, expected = _sealed(tmp_path)
    assert audit_journal(raw, summary, **expected) is False
    seals = []

    def seal_during_dispatch(*_):
        seals.append(journal.seal())
        return _OK

    journal = RequestJournal(tmp_path / "pending", expected["route"], seal_during_dispatch, source="fixture")
    journal.exchange(_CHAT, json.dumps(_REQUEST).encode())
    raw = journal.path.read_bytes()
    assert json.loads(raw)["phase"] == "pending"
    assert (
        audit_journal(raw, seals[0], route=expected["route"], attempt=journal.attempt, source="fixture")
        is False
    )


def test_rejections_and_overflow_are_accounted_for_but_not_verified(tmp_path):
    route = ModelRoute("chat", "client", "forwarded", ("pinned",), 1, 4)
    journal = RequestJournal(tmp_path / "mixed", route, Mock(return_value=_OK), source="fixture")
    journal.exchange("/v1/messages", b"")
    journal.exchange(_CHAT, b"bad")
    journal.exchange(_CHAT, b'{"model":"unknown"}')
    for _ in range(34):
        journal.exchange(_CHAT, json.dumps(_REQUEST).encode())
    summary = journal.seal()
    raw = journal.path.read_bytes()
    expected = dict(route=route, attempt=journal.attempt, source="fixture")
    assert summary["overflow"] and summary["reserved"] == 1
    assert audit_journal(raw, summary, **expected) is False
    rows = [json.loads(line) for line in raw.splitlines()]
    changes = [{} for _ in rows]
    changes[0] = {"protocol": "chat"}
    with pytest.raises(ValueError):
        audit_journal(_rewrite(raw, summary, *changes), summary, **expected)
    changes[0] = {}
    changes[-1] = {"offered": {"count": 0, "primary": False, "shadow": True}}
    with pytest.raises(ValueError):
        audit_journal(_rewrite(raw, summary, *changes), summary, **expected)


@pytest.mark.parametrize(
    "change",
    [
        {"sequence": True},
        {"sequence": 2},
        {"started_ms": False},
        {"ended_ms": -1},
        {"attempt_id": "a" * 32},
        {"source": "upstream"},
        {"phase": "unknown"},
        {"protocol": "messages"},
        {"reason": "invalid_response"},
        {"requested_model": "other"},
        {"forwarded_model": "client"},
        {"returned_model": "forwarded"},
        {"model_state": "mismatch"},
        {"streamed": 0},
        {"output_limit": 5},
        {"output_limit": 1},
        {"output_limit": True},
        {"offered": {"count": 1, "primary": True, "shadow": True}},
        {"offered": {"count": 2**63, "primary": False, "shadow": False}},
        {"offered": {"count": True, "primary": False, "shadow": False}},
        {"offered": {"count": 2, "primary": 1, "shadow": True}},
        {"offered": {"count": 0, "primary": False, "shadow": False, "name": "arbitrary"}},
        {"stop_reason": None},
        {"stop_reason": "failed"},
        {"stop_reason": "fiction"},
        {"http_status": 200.0},
        {"http_status": 201},
        {"relay_status": 502},
        {"complete": 1},
        {"input_tokens": -1},
        {"output_tokens": 2.0},
        {"total_tokens": True},
        {"extra": "arbitrary"},
    ],
)
def test_rehashed_row_cannot_forge_a_success(tmp_path, change):
    raw, summary, expected = _sealed(tmp_path, _OK)
    with pytest.raises(ValueError):
        audit_journal(_rewrite(raw, summary, change), summary, **expected)


def test_coordinated_forgery_of_total_still_fails_arithmetic(tmp_path):
    raw, summary, expected = _sealed(tmp_path, _OK)
    raw = _rewrite(raw, summary, {"total_tokens": 7})
    summary["usage"]["total_tokens"]["reported"] = 7
    with pytest.raises(ValueError):
        audit_journal(raw, summary, **expected)


def test_reported_counts_must_be_representable_even_if_they_add_up(tmp_path):
    raw, summary, expected = _sealed(tmp_path, _OK)
    counts = {"input_tokens": 2**63, "total_tokens": 2**63 + 2}
    raw = _rewrite(raw, summary, counts)
    for key, value in counts.items():
        summary["usage"][key]["reported"] = value
    with pytest.raises(ValueError):
        audit_journal(raw, summary, **expected)


def test_failed_delivery_still_records_partial_metadata_without_passing(tmp_path):
    data = b"data: " + json.dumps(_CHAT_DATA).encode() + b"\n\n"  # missing [DONE]
    raw, summary, expected = _sealed(
        tmp_path, ModelReply(200, data, True), requests=[dict(_REQUEST, stream=True)]
    )
    row = json.loads(raw)
    assert row["stop_reason"] == "stop" and row["model_state"] == "matched"
    assert summary["usage_complete"] and audit_journal(raw, summary, **expected) is False
    with pytest.raises(ValueError):
        audit_journal(_rewrite(raw, summary, {"complete": True}), summary, **expected)


def test_external_source_cannot_be_relabelled_merely_by_editing_the_summary(tmp_path):
    # Synthetic transport even when exercising the upstream label.
    raw, summary, expected = _sealed(tmp_path, _OK, source="upstream")
    assert audit_journal(raw, summary, **expected) is True
    with pytest.raises(ValueError):
        audit_journal(raw, dict(summary, source="fixture"), **{**expected, "source": "fixture"})


@pytest.mark.parametrize(
    "change",
    [
        {"trace_sha256": "0" * 64},
        {"source": "upstream"},
        {"attempt_id": "a" * 32},
        {"route": {}},
        {"elapsed_ms": -1},
        {"rows": True},
        {"verified": 1.0},
        {"reserved": 2},
        {"all_matched": 1},
        {"usage_complete": False},
        {"unknown": 1},
        {"responses": 0},
        {"rejected": 1},
        {"overflow": 1, "rejected": 1, "all_matched": False},
        {"extra": 1},
    ],
)
def test_summary_is_rebuilt_including_exact_numeric_types(tmp_path, change):
    raw, summary, expected = _sealed(tmp_path, _OK)
    with pytest.raises(ValueError):
        audit_journal(raw, {**summary, **change}, **expected)


def test_parallel_turns_may_finish_out_of_order_but_cannot_exceed_limits(tmp_path):
    raw, summary, expected = _sealed(tmp_path, _OK, _OK)
    summary["elapsed_ms"] = 10
    first = {"started_ms": 1, "ended_ms": 8}
    second = {"started_ms": 2, "ended_ms": 5}
    raw = _rewrite(raw, summary, first, second)
    assert audit_journal(raw, summary, **expected)
    for change in ({"started_ms": 0}, {"started_ms": 6}, {"ended_ms": 11}):
        altered = _rewrite(raw, summary, first, {**second, **change})
        with pytest.raises(ValueError):
            audit_journal(altered, summary, **expected)
    raw = _rewrite(raw, summary, first, second)
    route = replace(expected["route"], max_requests=1)
    summary["route"] = asdict(route)
    with pytest.raises(ValueError):
        audit_journal(raw, summary, **{**expected, "route": route})


def test_broken_json_lines_rejected_without_echoing_input(tmp_path):
    raw, summary, expected = _sealed(tmp_path, _OK)
    duplicate = raw.replace(b"{", b'{"sequence":1,', 1)
    for bad in (raw[:-1], duplicate, raw + b"\n", b"[]\n", b"\xff\n", b"sensitive-record\n", b"{}\n"):
        summary["trace_sha256"] = hashlib.sha256(bad).hexdigest()
        with pytest.raises(ValueError) as error:
            audit_journal(bad, summary, **expected)
        assert "sensitive-record" not in str(error.value)
