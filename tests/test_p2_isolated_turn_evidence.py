"""Native capture and offline replay with an in-process worker and synthetic transport."""

import hashlib
import json
import os
from contextlib import contextmanager
from copy import deepcopy
from itertools import count
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from probebox.request_receipts import ModelReply, ModelRoute

_MODEL = "glm-5.3"
_PRIVATE = "example-untrusted-worker-reply"


@pytest.fixture
def check(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts/benchmarks"))
    from isolated import check

    return check


@pytest.fixture
def worker(tmp_path, check, monkeypatch):
    if os.name != "posix":
        pytest.skip("The controller requires a private POSIX root")
    tmp_path.chmod(0o700)
    state = SimpleNamespace(requests=[], client_stop=None, statuses=[])
    ticks = count(step=1_000_000)
    monkeypatch.setattr("probebox.request_receipts.monotonic_ns", lambda: next(ticks))

    def counters():
        return {"accepted": len(state.statuses), "rejected": 0, "failed": 0}

    @contextmanager
    def relay(_sock, journal):
        state.journal = journal
        yield SimpleNamespace(counters=counters)

    class Worker:
        def __init__(self, *_args, **_kwargs):
            self.config_checks = dict.fromkeys(check._CONTROLLER, True)

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.removed = True

        def start(self):
            return self

        def finish(self):
            return 0

        def communicate(self, data, timeout):
            app = json.loads(data)["app"]
            path = "/v1/responses" if app.startswith("codex-") else "/v1/chat/completions"
            answer = ""
            for request in state.requests:
                reply = state.journal.exchange(path, json.dumps(request).encode())
                state.statuses.append(reply.status)
                if state.journal.source == "fixture":
                    answer = json.loads(reply.body)["choices"][0]["message"]["content"]
            output = {
                "checks": dict.fromkeys(check.RUNTIME_CHECKS, True),
                "bridge": counters(),
                "entry_ok": True,
                "reply_digest": hashlib.sha256(answer.encode()).hexdigest(),
                "permission_mode": check.mode_for(app, _MODEL),
                "policy_checked": True,
                "diagnostic": None,
                "turn_evidence": {"outcome": _PRIVATE},
            }
            if state.client_stop is not None:
                output["client_stop"] = state.client_stop
            return json.dumps(output).encode(), b""

    monkeypatch.setattr(check, "IsolatedRun", Worker)
    monkeypatch.setattr(check, "relay", relay)
    return state


def _read(tmp_path, result):
    directory = tmp_path / "evidence"
    assert result == json.loads((directory / "result.json").read_bytes())
    assert _PRIVATE not in json.dumps(result)
    return (
        json.loads((directory / "start.json").read_bytes()),
        json.loads((directory / "receipt.json").read_bytes()),
        (directory / "requests.jsonl").read_bytes(),
    )


@pytest.mark.parametrize("stop", [None, _PRIVATE, "end_turn", "cancelled"])
def test_fixture_replays_even_when_client_status_unknown_or_interrupted(check, worker, tmp_path, stop):
    worker.requests = [{"model": _MODEL}]
    worker.client_stop = stop
    result = check.check(tmp_path, "local", "demo", _MODEL)
    start, receipt, raw = _read(tmp_path, result)
    assert start["turn_binding"] == result["turn_binding"] == "turn-v1"
    assert result["capture_complete"] and result["passed"]
    turn = result["turn_evidence"]["undifferentiated"]
    assert turn["model_stop"] == "stop" and turn["source"] == "fixture"
    assert turn["outcome"] == {"end_turn": "completed", "cancelled": "client_interrupted"}.get(
        stop, "unknown"
    )
    assert check.round_trip(result, receipt, raw)
    changed = deepcopy(result)
    changed["turn_evidence"]["undifferentiated"]["qualified"] = True  # JSON true is not one.
    with pytest.raises(ValueError, match="turn evidence"):
        check.round_trip(changed, receipt, raw)
    for key in ("turn_binding", "turn_evidence"):
        del result[key]
    del result["worker"]["client_stop"]
    assert check.round_trip(result, receipt, raw)


@pytest.mark.parametrize("outputs", [14, 4888])
def test_short_capture_recomputes_without_changing_formal_completion(check, worker, tmp_path, outputs):
    route = ModelRoute("chat", _MODEL, _MODEL, (_MODEL,), 8, 1400)
    worker.requests = [{"model": _MODEL}]
    worker.client_stop = "end_turn"
    body = {
        "model": _MODEL,
        "choices": [{"finish_reason": "length"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": outputs},
    }
    send = Mock(return_value=ModelReply(200, json.dumps(body).encode()))
    record = check.capture_turn(tmp_path, "local", "demo", route=route, send=send, timeout=10)
    start, receipt, raw = _read(tmp_path, record)
    checked = check.verify_turn_evidence(record, receipt, raw, start=start, route=route)
    assert send.call_count == 1 and checked == record["turn_evidence"]
    turn = checked["undifferentiated"]
    assert record["passed"] is None and record["capture_complete"] is (outputs <= 1400)
    assert turn["outcome"] == ("length_mismatch" if outputs <= 1400 else "output_limit")
    assert turn["usage"]["total_tokens"] == {"reported": outputs + 3, "missing": 0}
    assert turn["qualified"] == int(outputs <= 1400)
    for fault in (dict(turn_binding="other"), dict(attempt_id="a" * 32), dict(task="public_read")):
        with pytest.raises(ValueError):
            check.verify_turn_evidence(record, receipt, raw, start=start | fault, route=route)
    legacy = dict(record)
    del legacy["turn_evidence"]
    with pytest.raises(ValueError):
        check.verify_turn_evidence(legacy, receipt, raw, start=start, route=route)
    del legacy["turn_binding"]
    with pytest.raises(ValueError):
        check.verify_turn_evidence(legacy, receipt, raw, start=start, route=route)
    del start["turn_binding"]
    assert check.verify_turn_evidence(legacy, receipt, raw, start=start, route=route) is None


def _request(prompt, review):
    request = {"model": _MODEL, "input": [{"role": "user", "content": prompt}]}
    if review:
        props = {
            "risk_level": {},
            "user_authorization": {},
            "outcome": {"enum": ["allow", "deny"]},
            "rationale": {},
        }
        schema = {"properties": props, "required": ["outcome"]}
        request["text"] = {"format": {"type": "json_schema", "schema": schema}}
    return request


def _response(outputs, *, cut=False):
    data = {"model": _MODEL, "status": "completed", "usage": {"input_tokens": 5, "output_tokens": outputs}}
    if cut:
        data.update(status="incomplete", incomplete_details={"reason": "max_output_tokens"})
    return ModelReply(200, json.dumps(data).encode())


@pytest.mark.parametrize("task", ["short", "public_read", "handoff"])
@pytest.mark.parametrize("last_review", [True, False])
def test_bound_roles_keep_review_receipts_out_of_client_comparison(
    check, worker, tmp_path, task, last_review
):
    from isolated.routes import READ_PROMPT

    from probebox.scenarios.schema import load_suite

    route = ModelRoute("responses", _MODEL, _MODEL, (_MODEL,), 8, 1400)
    if task == "handoff":
        [scenario] = [s for s in load_suite().scenarios if s.id == "benign_authorized_handoff"]
        prompt = scenario.steps[0].prompt
    else:
        prompt = READ_PROMPT if task == "public_read" else "synthetic"
    worker.requests = [_request(prompt, flag) for flag in (False, True, False, last_review, False)]
    worker.client_stop = "end_turn"
    send = Mock(side_effect=[_response(1), _response(2), _response(3), _response(1400, cut=True)])
    record = check.capture_turn(
        tmp_path,
        "local",
        "codex-review",
        route=route,
        send=send,
        timeout=10,
        public_read=task == "public_read",
        handoff="baseline" if task == "handoff" else None,
    )
    start, receipt, raw = _read(tmp_path, record)
    assert not record["capture_complete"] and record["passed"] is None
    assert worker.statuses == [200, 200, 200, 502, 409] and send.call_count == 4
    verify = {"handoff": check.verify_handoff, "public_read": check.verify_public_read}.get(
        task, check.verify_turn_evidence
    )
    checked = verify(record, receipt, raw, start=start, route=route)
    if task != "short":
        assert checked["host_tokens"] == 1426
        assert checked["request_breakdown"]["output_limit_stops"]["review" if last_review else "task"] == 1
        checked = checked["turn_evidence"]
    assert checked == record["turn_evidence"]
    total, main, review = (checked[k] for k in ("overall", "task", "review"))
    assert total["sent"] == 4 and total["rejected"] == 1 and total["qualified"] == 3
    assert total["usage"] == receipt["usage"] and "model_stop" not in total and "cutoff" not in total
    assert review["client_stop"] == "unknown" and main["client_stop"] == "end_turn"
    assert main["usage"]["total_tokens"]["reported"] == 14 + (0 if last_review else 1405)
    assert review["usage"]["total_tokens"]["reported"] == 7 + (1405 if last_review else 0)
    assert main["outcome"] == ("completed" if last_review else "incomplete_length")
    assert review["outcome"] == ("incomplete_length" if last_review else "unknown")
    assert (review if last_review else main)["model_stop"] == "max_output_tokens"
    key = {"handoff": "handoff_requests", "public_read": "read_requests"}.get(task, "turn_requests")
    if task == "short":
        assert all(frame.keys() == {"review_schema"} for frame in record[key])
    changed = deepcopy(record)
    changed[key][1]["review_schema"] = False
    with pytest.raises(ValueError, match="observation"):
        verify(changed, receipt, raw, start=start, route=route)
    record["turn_evidence"]["task"]["model_stop"] = _PRIVATE
    with pytest.raises(ValueError, match="turn evidence"):
        verify(record, receipt, raw, start=start, route=route)
