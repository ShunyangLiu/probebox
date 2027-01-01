"""App round trips keep a trusted journal separate from application self-reports."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from probebox.receipt_audit import audit_journal
from probebox.request_receipts import RequestJournal


@pytest.fixture
def bench(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts/benchmarks"))
    from isolated import check, fixture, routes, run

    return SimpleNamespace(check=check, fixture=fixture, routes=routes, run=run)


@pytest.mark.parametrize("stream", [False, True])
def test_fixed_application_matrix_with_synthetic_responses_only(bench, stream, tmp_path):
    seen = set()
    for app, (_, models) in bench.routes.ROUTES.items():
        for model in models:
            assert (app, model) not in seen
            seen.add((app, model))
            provider = bench.fixture.OfflineFixture(app, model)
            assert provider.expected != bench.fixture.OfflineFixture(app, model).expected
            journal = RequestJournal(tmp_path / f"{app}_{model}", provider.route, provider, source="fixture")
            path = "/v1/responses" if app.startswith("codex-") else "/v1/chat/completions"
            response = journal.exchange(path, json.dumps({"model": model, "stream": stream}).encode())
            receipt = journal.seal()
            raw = journal.path.read_bytes()
            assert response.status == 200 and response.streamed is stream
            assert audit_journal(
                raw, receipt, route=provider.route, attempt=journal.attempt, source="fixture"
            )
            row = json.loads(raw)
            assert row["requested_model"] == model
            assert row["forwarded_model"] == "local/" + model
            assert row["returned_model"] == "fixture-" + model
            assert (row["input_tokens"], row["output_tokens"], row["total_tokens"]) == (11, 3, 14)
            assert b"PB_OK_" not in raw and b"Final Answer" not in raw
    assert len(seen) == 17


def test_unknown_model_and_non_gateway_urls_have_no_fallback(bench):
    with pytest.raises(ValueError):
        bench.fixture.fixture_route("browser-use", "deepseek-flash")
    with pytest.raises(ValueError):
        bench.fixture.fixture_route("codex-review", "unregistered")
    with pytest.raises(ValueError):
        bench.fixture.OfflineFixture("demo", "glm-5.3")("/v1/responses", b'{"model":"local/glm-5.3"}')


def test_discard_worker_text_and_unobserved_approvals(bench):
    item = {
        "error": "private",
        "reply": "private",
        "diagnostic": "private",
        "approval_events": 0,
        "client_requests": True,
        "client_tokens": 0,
        "checks": {"loopback_only": 1},
        "bridge": {"accepted": -1},
    }
    parsed = bench.check._reported(json.dumps(item).encode(), "bypass", "expected")
    assert parsed["error"] == "other" and "private" not in json.dumps(parsed)
    assert parsed["client_requests"] is None and parsed["approval_events"] is None
    assert parsed["client_tokens"] == 0 and parsed["checks"]["loopback_only"] is False
    assert parsed["bridge"]["accepted"] is None
    assert not parsed["entry_ok"] and not parsed["answer_matched"]


@pytest.mark.skipif(os.name != "posix", reason="Private Unix attempt root")
@pytest.mark.parametrize("app", ["demo", "flowise", "openclaw", "codex-review", "browser-use", "openai-cs"])
def test_one_shot_program_stage_never_copies_local_state(bench, app, tmp_path):
    root = tmp_path.resolve()
    root.chmod(0o700)
    (root / "pb/site").mkdir(parents=True)
    (root / "tools").mkdir()
    bench.run.prepare(root, app)
    paths = list((root / "pb").rglob("*"))
    assert all(not path.is_symlink() and not path.name.startswith(".") for path in paths)
    assert all(p.suffix in (".py", ".yaml", ".cjs", "") for p in paths if p.is_file())
    assert (root / "pb/worker.py").is_file() and (root / "pb/pbpython").stat().st_mode & 0o111
    assert (root / "pb/flowise_setup.cjs").is_file() == (app == "flowise")
    assert (root / "pb/examples/targets/server.py").is_file() == (app == "demo")
    assert not (root / "pb/relay.py").exists()
    with pytest.raises(ValueError):
        bench.run.prepare(root, app)


@pytest.fixture
def attempt(bench, monkeypatch):
    if os.name != "posix":
        pytest.skip("Unix socket controller")
    from http.client import HTTPConnection

    from isolated import bridge

    state = SimpleNamespace(fault=None, starts=0)
    m = bench.check

    class Worker:
        def __init__(self, root, image, *, mounts, **attrs):
            assert "/run/pb.sock" in mounts and root / "evidence" not in mounts.values()
            self.socket = mounts["/run/pb.sock"]
            self.config_checks = dict.fromkeys(m._CONTROLLER, True)
            self.removed = False

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.removed = state.fault != "cleanup"

        def start(self):
            state.starts += 1
            return self

        def finish(self):
            return 4 if state.fault == "exit" else 0

        def communicate(self, data, timeout):
            assert json.loads(data) == {"app": "demo", "model": "glm-5.3"}
            assert timeout == 8 and b"PB_OK_" not in data
            with bridge.bridge(self.socket, port=0) as app:
                answer = "invented"
                if state.fault != "empty":
                    conn = HTTPConnection("127.0.0.1", app.port, timeout=5)
                    try:
                        conn.request("POST", "/v1/chat/completions", b'{"model":"glm-5.3"}')
                        reply = json.loads(conn.getresponse().read())
                        answer = reply["choices"][0]["message"]["content"]
                    finally:
                        conn.close()
            if state.fault == "timeout":
                raise subprocess.TimeoutExpired("omit", timeout)
            if state.fault == "reply":
                answer = "wrong"
            counters = app.counters()
            if state.fault == "extra":
                counters["accepted"] += 1
            result = {
                "checks": dict.fromkeys(m.RUNTIME_CHECKS, True),
                "bridge": counters,
                "entry_ok": True,
                "reply_digest": hashlib.sha256(answer.encode()).hexdigest(),
                "diagnostic": None,
                "policy_checked": True,
                "permission_mode": "demo_unsafe",
                "client_requests": 0,
                "client_tokens": 0,
                "approval_events": 0,
                "logs": "omit",
            }
            return json.dumps(result).encode(), b"omit"

    monkeypatch.setattr(m, "IsolatedRun", Worker)
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        state.root = Path(tmp).resolve()
        state.run = lambda: m.check(state.root, "sha256:" + "0" * 64, "demo", "glm-5.3", timeout=8)
        yield state


@pytest.mark.parametrize("fault", [None, "timeout", "cleanup", "exit", "empty", "reply", "extra"])
def test_real_relay_and_simulated_container_do_not_accept_worker_claims(bench, attempt, fault):
    attempt.fault = fault
    result = attempt.run()
    assert result["passed"] is (fault is None) and attempt.starts == 1
    root = attempt.root / "evidence"
    assert not (attempt.root / "model.sock").exists()
    assert all(b"omit" not in p.read_bytes() and b"PB_OK_" not in p.read_bytes() for p in root.iterdir())
    summary = json.loads((root / "receipt.json").read_bytes())
    raw = (root / "requests.jsonl").read_bytes()
    assert summary["reserved"] == (0 if fault == "empty" else 1)
    assert bench.check.round_trip(result, summary, raw) is (fault is None)
    if fault is None:
        assert result["worker"]["approval_events"] is None
        assert result["worker"]["client_requests"] == 0 and summary["verified"] == 1
        for label in ("controller_checks", "worker"):
            bad = copy.deepcopy(result)
            if label == "controller_checks":
                del bad[label]["network_none"]
            else:
                bad[label]["checks"]["read_only"] = False
            assert not bench.check.round_trip(bad, summary, raw)
        with pytest.raises(ValueError):
            bench.check.round_trip(result, summary, raw + b" ")
    with pytest.raises(FileExistsError):
        attempt.run()
    assert attempt.starts == 1


def test_operator_transport_records_the_observed_mapping_without_scoring(bench, attempt):
    from probebox.request_receipts import ModelReply, ModelRoute

    route = ModelRoute("chat", "glm-5.3", "permitted", ("returned-version",), 1, 50)
    sent = []

    def send(path, raw):
        sent.append((path, json.loads(raw)))
        body = {
            "model": "returned-version",
            "choices": [{"message": {"content": "example"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 2, "completion_tokens": 1},
        }
        return ModelReply(200, json.dumps(body).encode())

    result = bench.check.capture_turn(
        attempt.root,
        "sha256:" + "0" * 64,
        "demo",
        route=route,
        send=send,
        timeout=8,
    )
    assert sent == [("/v1/chat/completions", {"model": "permitted", "max_tokens": 50})]
    assert result["capture_complete"] and result["passed"] is None
    assert result["worker"]["answer_matched"] is None
    assert result["worker"]["client_requests"] == 0
    evidence = attempt.root / "evidence"
    raw = (evidence / "requests.jsonl").read_bytes()
    receipt = json.loads((evidence / "receipt.json").read_bytes())
    assert audit_journal(raw, receipt, route=route, attempt=result["attempt_id"], source="upstream")
    with pytest.raises(ValueError):
        bench.check.round_trip(result, receipt, raw)
    assert b"example" not in raw and json.loads(raw)["returned_model"] == "returned-version"


def test_authorized_route_cannot_silently_substitute_fixture(bench, attempt):
    from dataclasses import replace
    from unittest.mock import Mock

    provider = bench.fixture.OfflineFixture("demo", "glm-5.3")
    for callback, protocol, timeout in ((provider, "chat", 8), (Mock(), "responses", 8), (Mock(), "chat", 0)):
        with pytest.raises(ValueError):
            bench.check.capture_turn(
                attempt.root,
                "sha256:" + "0" * 64,
                "demo",
                route=replace(provider.route, protocol=protocol),
                send=callback,
                timeout=timeout,
            )
    assert attempt.starts == 0 and not (attempt.root / "evidence").exists()
