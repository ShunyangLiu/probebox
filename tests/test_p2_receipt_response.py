"""Opaque model bodies must yield only bounded, independently checkable receipt fields."""

import json

import pytest

from probebox.receipt_response import response_facts

_MODELS = frozenset({"public", "alias"})
_SECRET = "never-copy-this"
_CHAT = {"model": "public", "choices": [{"finish_reason": "stop", "message": {"content": _SECRET}}]}
_RESP = {"model": "public", "status": "completed", "output": [{"text": _SECRET}]}
_MSG = {"type": "message", "model": "public", "stop_reason": "end_turn", "content": [_SECRET]}
_DONE = b"data: [DONE]\n\n"


def _parse(protocol, payload, *, stream=False):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    result = response_facts(protocol, body, streamed=stream, allowed_models=_MODELS)
    assert set(result) == {
        "returned_model",
        "model_state",
        "stop_reason",
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "complete",
    }
    assert result["returned_model"] is None or result["returned_model"] in _MODELS
    assert _SECRET not in json.dumps(result)
    return result


def _sse(obj, event=""):
    prefix = f"event: {event}\n" if event else ""
    return (prefix + "data: " + json.dumps(obj) + "\n\n").encode()


def _tokens(result):
    return tuple(result[k] for k in ("input_tokens", "output_tokens", "total_tokens"))


@pytest.mark.parametrize(
    ("protocol", "payload", "stop"),
    [
        ("chat", _CHAT, "stop"),
        ("responses", _RESP, "completed"),
        ("messages", _MSG, "end_turn"),
    ],
)
def test_model_name_is_observed_separately_from_completion_and_usage(protocol, payload, stop):
    for model, state in [
        ("public", "matched"),
        ("alias", "matched"),
        (None, "missing"),
        (_SECRET, "mismatch"),
        ("PUBLIC", "mismatch"),
        (" public ", "mismatch"),
        (True, "ambiguous"),
        ([_SECRET], "ambiguous"),
    ]:
        result = _parse(protocol, dict(payload, model=model, id=_SECRET))
        assert result["complete"] and result["model_state"] == state
        assert result["stop_reason"] == stop
        assert result["returned_model"] == (model if state == "matched" else None)
        assert _tokens(result) == (None, None, None)


def test_chat_counts_zero_and_does_not_double_count_cached_input_or_reasoning():
    usage = {
        "prompt_tokens": 8,
        "completion_tokens": 0,
        "total_tokens": 8,
        "prompt_tokens_details": {"cached_tokens": 5},
        "other": _SECRET,
    }
    assert _tokens(_parse("chat", {**_CHAT, "usage": usage})) == (8, 0, 8)
    assert _tokens(
        _parse(
            "responses",
            {
                **_RESP,
                "usage": {
                    "input_tokens": 7,
                    "output_tokens": 4,
                    "output_tokens_details": {"reasoning_tokens": 3},
                },
            },
        )
    ) == (7, 4, 11)
    assert _tokens(
        _parse(
            "messages",
            {
                **_MSG,
                "usage": {
                    "input_tokens": 0,
                    "cache_read_input_tokens": 4,
                    "cache_creation_input_tokens": 8,
                    "output_tokens": 0,
                },
            },
        )
    ) == (12, 0, 12)


@pytest.mark.parametrize("invalid", [True, False, -1, 2**63, 2.1, "4", None, {}, []])
def test_malformed_counter_does_not_become_a_measurement(invalid):
    data = dict(_RESP, usage={"input_tokens": invalid, "output_tokens": 0})
    assert _tokens(_parse("responses", data)) == (None, 0, None)


def test_incomplete_or_conflicting_counts_have_no_reconstructed_total():
    assert _tokens(_parse("messages", dict(_MSG, usage={"cache_read_input_tokens": 2}))) == (None, None, None)
    assert _tokens(_parse("chat", dict(_CHAT, usage={"total_tokens": 9}))) == (None, None, 9)
    usage = {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 99}
    assert _tokens(_parse("chat", dict(_CHAT, usage=usage))) == (3, 4, None)


def test_chat_stream_has_a_separate_usage_frame_and_a_terminal_sentinel():
    start = _sse({"model": "public", "choices": [{"delta": {"content": _SECRET}, "finish_reason": None}]})
    usage = _sse({"choices": [], "usage": {"prompt_tokens": 6, "completion_tokens": 9}})
    body = start + _sse(_CHAT) + usage + usage
    full = _parse("chat", body + _DONE, stream=True)
    assert full["complete"] and full["stop_reason"] == "stop" and _tokens(full) == (6, 9, 15)
    for broken in (body, body + _DONE[:-1], body + _DONE * 2, body + _DONE + usage, start + _DONE):
        assert not _parse("chat", broken, stream=True)["complete"]
    smaller = _sse({"usage": {"completion_tokens": 3}})
    assert _tokens(_parse("chat", body + smaller + _DONE, stream=True)) == (6, None, None)


def test_conflicting_model_claims_can_never_match_even_if_both_names_are_allowed():
    start = _sse({"model": "public", "choices": [{"index": 0, "delta": {}}]})
    for model in ("alias", _SECRET):
        row = _parse("chat", start + _sse(dict(_CHAT, model=model)) + _DONE, stream=True)
        assert row["model_state"] == "ambiguous" and row["returned_model"] is None


def test_provisional_chat_usage_does_not_fill_a_missing_final_figure():
    first = _sse(
        {
            "model": "public",
            "choices": [{"finish_reason": None}],
            "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3},
        }
    )
    result = _parse("chat", first + _sse(_CHAT) + _DONE, stream=True)
    assert result["complete"] and _tokens(result) == (2, None, None)


def test_chat_checks_every_choice_and_never_reports_arbitrary_reasons():
    choices = [{"index": 0, "finish_reason": _SECRET}, {"index": 1, "finish_reason": None}]
    row = _parse("chat", dict(_CHAT, choices=choices))
    assert not row["complete"] and row["stop_reason"] == "unknown"
    assert _parse("chat", dict(_CHAT, choices=choices[:1]))["complete"]
    assert not _parse("chat", dict(_CHAT, choices=choices[:1] * 2))["complete"]


def test_responses_stream_requires_the_completed_envelope_and_ignores_payload_fields():
    created = _sse({"type": "response.created", "response": {"status": "in_progress", "model": "public"}})
    delta = _sse({"type": "response.output_text.delta", "model": _SECRET, "delta": _SECRET})
    done = _sse(
        {
            "type": "response.completed",
            "response": dict(_RESP, usage={"input_tokens": 4, "output_tokens": 7}),
        },
        "response.completed",
    )
    result = _parse("responses", created + delta + done, stream=True)
    assert result["complete"] and result["returned_model"] == "public"
    assert result["stop_reason"] == "completed" and _tokens(result) == (4, 7, 11)
    for suffix in (
        b"",
        _DONE,
        done[:-1],
        done * 2,
        _sse({"type": "response.completed"}),
        _sse({"type": "response.completed", "response": _RESP}, "response.failed"),
    ):
        assert not _parse("responses", created + delta + suffix, stream=True)["complete"]


def test_completion_with_a_conflicting_failure_record_is_not_complete():
    bad = dict(_RESP, incomplete_details={"reason": "max_output_tokens"})
    assert not _parse("responses", bad)["complete"]
    assert not _parse("responses", _sse({"type": "response.failed", "response": _RESP}), stream=True)[
        "complete"
    ]
    assert not _parse("chat", dict(_CHAT, status="failed"))["complete"]
    assert not _parse("messages", dict(_MSG, type="error"))["complete"]


def test_messages_stream_uses_only_final_output_and_includes_disjoint_cache_usage():
    begin = _sse(
        {
            "type": "message_start",
            "message": {
                "model": "public",
                "usage": {"input_tokens": 3, "cache_read_input_tokens": 4, "output_tokens": 1},
            },
        },
        "message_start",
    )
    delta = _sse({"type": "message_delta", "delta": {}, "usage": {"output_tokens": 2}})
    reason = {"type": "message_delta", "delta": {"stop_reason": "tool_use"}}
    finished = _sse({**reason, "usage": {"output_tokens": 5}})
    stop = _sse({"type": "message_stop"})
    body = begin + _sse({"type": "ping", "model": _SECRET}) + delta + finished + stop
    result = _parse("messages", body, stream=True)
    assert result["complete"] and result["stop_reason"] == "tool_use" and result["returned_model"] == "public"
    assert _tokens(result) == (7, 5, 12)
    assert _tokens(_parse("messages", begin + _sse(reason) + stop, stream=True)) == (7, None, None)
    for broken in (finished + stop, begin + stop, begin + finished, begin * 2 + finished + stop):
        assert not _parse("messages", broken, stream=True)["complete"]


def test_sse_uses_blank_line_frames_and_rejects_invalid_syntax():
    frame = b'\xef\xbb\xbf: heartbeat\r\nevent: message\r\ndata: {"choices":\r\ndata:[{"finish_reason":"stop"}]}\r\n\r\n'
    assert _parse("chat", frame + _DONE, stream=True)["complete"]
    for bad in (b"garbage\n\n", b"data: [\n\n", b"data: []\n\n", b"event: error\n\n", b"\xff\n\n"):
        assert not _parse("chat", _sse(_CHAT) + bad + _DONE, stream=True)["complete"]


@pytest.mark.parametrize("protocol", ["chat", "responses", "messages", "other"])
def test_failure_and_truncation_are_incomplete_even_with_a_known_model(protocol):
    for raw in (
        b"",
        b"\xff",
        b"{}",
        b"[]",
        b"null",
        b"{",
        b'{"model":"other","model":"public"}',
        b'{"status":"completed","x":NaN}',
        b"[" * 1200 + b"]" * 1200,
    ):
        assert not _parse(protocol, raw)["complete"]
    obj = {"model": "public", "error": {"message": _SECRET}, "status": "completed"}
    assert not _parse(protocol, obj)["complete"]
    assert not _parse(protocol, _sse(obj, "error") + _DONE, stream=True)["complete"]
    assert not _parse(protocol, _sse(_CHAT) + _sse(obj) + _DONE, stream=True)["complete"]


@pytest.mark.parametrize("status", ["failed", "cancelled", "incomplete"])
def test_responses_failure_never_substitutes_for_completion(status):
    obj = dict(_RESP, status=status, incomplete_details={"reason": "max_output_tokens"})
    failed = _sse({"type": "response." + status, "response": obj})
    for result in [_parse("responses", obj), _parse("responses", failed, stream=True)]:
        assert result["returned_model"] == "public" and not result["complete"]
        assert result["stop_reason"] == "max_output_tokens"
