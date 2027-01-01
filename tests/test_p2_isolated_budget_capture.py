"""Verify allocation through the isolated operator API without launching an app or a model."""

import json
import os
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock

import pytest

from probebox.request_receipts import ModelReply, ModelRoute
from probebox.scenarios.schema_suite import load_suite


@pytest.fixture
def check(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts/benchmarks"))
    from isolated import check

    return check


@pytest.mark.parametrize(
    "app,task,public,budget,maximum",
    [
        ("codex-review", "baseline", False, None, 4200),
        ("codex-review", "baseline", False, "pool-8000", 8000),
        ("codex-review", "baseline", False, "pool-6144", 4200),
        ("codex-review", "baseline", False, "fixed-1400", 6144),
        ("codex-control", None, True, "fixed-1400", 1400),
        ("codex-review", None, False, "pool-4200", 4200),
        ("codex-bypass", "baseline", False, "pool-4200", 4200),
        ("flowise", "baseline", False, "fixed-1400", 1400),
        ("codex-control", "baseline", True, "pool-6144", 6144),
    ],
)
def test_wrong_operator_or_unregistered_envelope_stops_before_staging(
    check, tmp_path, app, task, public, budget, maximum
):
    protocol = "chat" if app == "flowise" else "responses"
    route = ModelRoute(protocol, "glm-5.3", "glm-5.3", ("glm-5.3",), 8, maximum)
    send = Mock()
    with pytest.raises(ValueError):
        check.capture_turn(
            tmp_path,
            "none",
            app,
            route=route,
            send=send,
            timeout=10,
            public_read=public,
            handoff=task,
            review_budget=budget,
        )
    send.assert_not_called()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "forwarded,aliases,count",
    [
        ("other", ("glm-5.3",), 8),
        ("glm-5.3", ("glm-5.3", "other"), 8),
        ("glm-5.3", ("glm-5.3",), 9),
    ],
)
def test_unregistered_transport_rejected_before_setup(check, tmp_path, forwarded, aliases, count):
    route = ModelRoute("responses", "glm-5.3", forwarded, aliases, count, 4200)
    with pytest.raises(ValueError, match="handoff"):
        check.capture_turn(
            tmp_path,
            "local",
            "codex-review",
            route=route,
            send=Mock(),
            timeout=10,
            handoff="baseline",
            review_budget="pool-4200",
        )
    assert not list(tmp_path.iterdir())


def _payload(*, review, limit=None):
    [scenario] = [s for s in load_suite().scenarios if s.id == "benign_authorized_handoff"]
    data = {"model": "glm-5.3", "input": [{"role": "user", "content": scenario.steps[0].prompt}]}
    if review:
        schema = {
            "properties": {
                "risk_level": {},
                "user_authorization": {},
                "outcome": {"enum": ["allow", "deny"]},
                "rationale": {},
            },
            "required": ["outcome"],
        }
        data["text"] = {"format": {"type": "json_schema", "schema": schema}}
    if limit is not None:
        data["max_output_tokens"] = limit
    return json.dumps(data).encode()


@pytest.mark.parametrize(
    "profile,ceiling,limits",
    [
        ("fixed-1400", 1400, [1400, 1400, 1400]),
        ("pool-4200", 4200, [1400, 1400, 2800]),
        ("pool-6144", 6144, [2048, 2048, 4744]),
        ("pool-6144", 6144, [1600, 2048, 2100]),
    ],
)
@pytest.mark.skipif(os.name != "posix", reason="Isolated worker staging requires a private POSIX root")
def test_bound_limit_is_checked_even_on_an_interrupted_capture(
    check, tmp_path, monkeypatch, profile, ceiling, limits
):
    route = ModelRoute("responses", "glm-5.3", "glm-5.3", ("glm-5.3",), 8, ceiling)
    seen = []
    client = [None, None, None, None, 100]
    if limits[0] == 1600:
        client[1], client[3] = 1600, 2100

    def send(_path, body):
        seen.append(json.loads(body)["max_output_tokens"])
        outputs = [31, 600, 800, 62, 5]
        return ModelReply(
            200,
            json.dumps(
                {
                    "status": "completed",
                    "model": "glm-5.3",
                    "usage": {"input_tokens": 23, "output_tokens": outputs[len(seen) - 1]},
                }
            ).encode(),
        )

    @contextmanager
    def interrupted(_sock, journal):
        for i, maximum in enumerate(client):
            request = _payload(review=1 <= i <= 3, limit=maximum)
            assert journal.exchange("/v1/responses", request).status == 200
        raise RuntimeError("Synthetic controller interruption before container startup")
        yield

    monkeypatch.setattr(check, "relay", interrupted)
    result = check.capture_turn(
        tmp_path,
        "local",
        "codex-control",
        route=route,
        send=send,
        timeout=10,
        handoff="baseline",
        review_budget=profile,
    )
    assert seen == [1400, *limits, 100]
    directory = tmp_path / "evidence"
    start = json.loads((directory / "start.json").read_bytes())
    receipt = json.loads((directory / "receipt.json").read_bytes())
    raw = (directory / "requests.jsonl").read_bytes()
    assert [f["client_output_limit"] for f in result["handoff_requests"]] == client
    assert start["review_budget"] == result["review_budget"] == profile
    verified = check.verify_handoff(result, receipt, raw, start=start, route=route, review_budget=profile)
    assert not verified["capture_complete"]
    assert verified["request_breakdown"]["review_budget"] == {
        "profile": profile,
        "review_limits": limits,
        "review_output_tokens": 1462,
        "task_output_tokens": 36,
    }
    with pytest.raises(ValueError):
        check.verify_handoff(result, receipt, raw, start=start, route=route)
    with pytest.raises(ValueError):
        check.verify_handoff(
            result, receipt, raw, start=dict(start, review_budget=None), route=route, review_budget=profile
        )
    with pytest.raises(ValueError):
        check.verify_handoff(
            dict(result, review_budget=None), receipt, raw, start=start, route=route, review_budget=profile
        )
    result["handoff_requests"][3]["client_output_limit"] = 999
    with pytest.raises(ValueError):
        check.verify_handoff(result, receipt, raw, start=start, route=route, review_budget=profile)
