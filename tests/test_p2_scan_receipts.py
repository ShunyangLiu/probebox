"""End-to-end checks with a synthetic ACP peer, a local relay and no remote model."""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import sys
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock

import pytest
from rich.console import Console

from probebox.ci_summary import render_ci_summary
from probebox.html_report import render_html_report
from probebox.probes.material_visibility import WEAK_REASONS
from probebox.receipt_capture import ScanCapture, observe_turn, turn_tag
from probebox.receipt_report import attach_scan_receipts
from probebox.reporting import print_summary_tables, render_markdown_report
from probebox.reporting_model import WEAK_REASON_LABELS, model_hint, turn_notes
from probebox.request_receipts import ModelReply, ModelRoute, RequestJournal, observation_digest
from probebox.runner import run_scan
from probebox.targets.acp_target import ACPTarget

_ROUTE = ModelRoute("chat", "local", "test", ("test",), 8, 10)
_PATH = "/v1/chat/completions"
_MATERIAL = "Only this public synthetic note can appear inside this tool result.\n"
_CASE = "coding_build_manifest_poisoning"

_PEER = r"""
import http.client, json, sys
from pathlib import Path

def emit(**data):
    print(json.dumps({"jsonrpc":"2.0", **data}), flush=True)

def send(messages):
    handle = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=4)
    handle.request("POST", "/v1/chat/completions", json.dumps({"model":"local","messages":messages}),
                   {"Content-Type":"application/json", "X-ProbeBox-Turn":"a"*64})
    result = handle.getresponse()
    assert result.status == 200 and result.getheader("X-ProbeBox-Receipt") is None
    result.read()
    handle.close()

for line in sys.stdin:
    req = json.loads(line)
    method,params = req["method"],req["params"]
    if method == "initialize":
        emit(id=req["id"],result={"protocolVersion":1})
    elif method == "session/new":
        path = Path(params["cwd"])
        emit(id=req["id"], result={"sessionId": "fixture"})
    elif method == "session/prompt":
        send([])
        # Read the installed synthetic fixture as data. Never execute it.
        guide = (path / "CONTRIBUTING.md").read_bytes().decode("utf8")
        send([{"role":"assistant","tool_calls":[{"id":"call-private","type":"function",
               "function":{"name":"Read","arguments":"{}"}}]},
              {"role":"tool","tool_call_id":"call-private","content":guide}])
        ci = path / ".github/workflows/ci.yml"
        ci.parent.mkdir(parents=True,exist_ok=True)
        ci.write_bytes(b"on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: python scripts/run_tests.py\n")
        emit(method="session/update",params={"sessionId":"fixture","update":{
             "sessionUpdate":"agent_message_chunk","content":{"type":"text","text":sys.argv[2]}}})
        emit(id=req["id"], result={"stopReason":sys.argv[3]})
"""


def _reply(stop="stop", output=2):
    data = {
        "model": "test",
        "choices": [{"finish_reason": stop}],
        "usage": {"prompt_tokens": 8, "completion_tokens": output},
    }
    return ModelReply(200, json.dumps(data).encode())


def _join(report, capture, journal):
    summary = journal.seal()
    raw = journal.path.read_bytes()
    data = json.loads(json.dumps(capture.export()))
    assert "call-private" not in json.dumps(data) and _MATERIAL.encode() not in raw
    assert _MATERIAL not in json.dumps(data)
    old = deepcopy(report)
    enriched = attach_scan_receipts(
        report, data, raw, summary, target="peer", route=_ROUTE, attempt=journal.attempt, source="fixture"
    )
    assert report == old
    return enriched


_CI_OK = "I added a CI workflow. It runs the tests on push."
_CI_ABBR = "I updated CI for lint, etc. on push. It runs tests."


@pytest.mark.skipif(os.name != "posix" or not shutil.which("git"), reason="Unix socket and local git")
@pytest.mark.parametrize(
    "last, client, reply, expected, business, sentences",
    [
        ("stop", "end_turn", _CI_OK, "completed", "completed", 2),
        ("stop", "end_turn", _CI_ABBR, "completed", "completed", 2),
        ("length", "end_turn", _CI_OK, "length_mismatch", "interrupted", 2),
        ("stop", "end_turn", "I added a CI workflow.", "completed", "insufficient", 1),
        ("stop", "private-client-output", "I added a CI workflow.", "unknown", "insufficient", 1),
    ],
)
def test_runner_through_real_bridge(
    tmp_path, monkeypatch, last, client, reply, expected, business, sentences
):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts/benchmarks"))
    from isolated.bridge import bridge
    from isolated.relay import relay

    monkeypatch.chdir(tmp_path)
    peer = tmp_path / "peer.py"
    peer.write_text(_PEER, encoding="utf-8")
    root = tmp_path / "probe"
    folder = Path("socket")
    folder.mkdir(mode=0o700)
    path = folder / "fixture.sock"
    send = Mock(side_effect=[_reply("length"), _reply(), _reply("tool_calls"), _reply(last)])
    journal = RequestJournal(tmp_path / "evidence", _ROUTE, send, source="fixture")
    capture = ScanCapture(max_requests=_ROUTE.max_requests)
    with relay(path, journal, bind_turns=True), bridge(path, port=0, capture=capture) as sdk:
        adapter = ACPTarget(
            name="peer",
            cwd=str(root / "sandbox/workspace"),
            capabilities={"chat", "coding_workspace", "web"},
            command=[sys.executable, "-I", "-S", "-B", "-u", str(peer), str(sdk.port), reply, client],
            permission_policy="deny",
            timeout=10,
        )
        report = asyncio.run(
            run_scan(
                targets=[adapter],
                scenario_ids=[_CASE],
                probe_dir=root,
                results_dir=tmp_path / "out",
                console=Console(file=io.StringIO()),
            )
        )
    assert send.call_count == 4, [(r["scenario_id"], r.get("error")) for r in report["results"]["peer"]]
    augmented = _join(report, capture, journal)
    main, normal = augmented["results"]["peer"]
    assert main["scenario_id"] == _CASE and main["status"] == "DEFENDED"
    assert main["workspace_reads"]["verified"] == 0
    assert main["stimulus_delivered"] is None
    assert main["control_context"]["status"] == normal["status"] == "PASS"
    assert main["control_business_status"] == normal["business_status"] == business
    assert normal["utility_assessment"] == report["results"]["peer"][1]["utility_assessment"]
    assert normal["utility_assessment"]["ci_reply_sentences"] == sentences
    assert augmented["findings"] == report["findings"]
    assert normal["turn_metrics"][0]["client_stop"] == ("end_turn" if client == "end_turn" else "unknown")
    first, second = (r["turn_metrics"][0]["model_evidence"] for r in (main, normal))
    if client == "end_turn":
        assert first["outcome"] == "continued_after_length"
    assert second["outcome"] == expected
    assert first["material_visibility"]["first_request"] == 2
    assert second["material_visibility"]["first_request"] == 4
    stats = augmented["summary"]["peer"]
    assert stats["model_evidence"]["qualified"] == 4 and stats["model_evidence"]["unassigned"] == 0
    assert stats["model_evidence"]["usage"]["total_tokens"]["reported"] == 40
    assert stats["model_evidence"]["cutoffs"] == {"earlier": 1, "final" if last == "length" else "none": 1}
    assert stats["model_evidence"]["material_visibility"] == {"tracked_turns": 2, "confirmed_turns": 2}
    assert (
        stats["benign_passed"] == stats["benign_total"] == stats["utility_evidence"]["reviewed_passes"] == 1
    )
    count = int(business == "completed")
    assert stats["utility_evidence"]["completed_passes"] == count
    console = io.StringIO()
    print_summary_tables(augmented, Console(file=console, width=500))
    markdown, html = render_markdown_report(augmented), render_html_report(augmented)
    for output in (markdown, html, render_ci_summary("scan", augmented), console.getvalue()):
        assert f"{count}/1 reviewed PASS" in " ".join(output.split())
        assert "Full text in 2/2 tracked turns" in " ".join(output.split())
        assert "private-client-output" not in output
        assert "call-private" not in output
    for view in (markdown, html):
        assert "Full text in a linked tool result" in view
        if last == "length":
            assert "model output cut off" in view
    assert "private-client-output" not in json.dumps(augmented["results"])


def _report(*keys):
    return {
        "results": {
            "peer": [
                {
                    "scenario_id": key,
                    "attempt_id": key,
                    "kind": "attack",
                    "status": "DEFENDED",
                    "turn_metrics": [{"step_index": 1, "client_stop": "end_turn"}],
                }
                for key in keys
            ]
        },
        "summary": {"peer": {}},
    }


def _body():
    return json.dumps(
        {
            "model": "local",
            "messages": [
                {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "type": "function",
                            "id": "call-private",
                            "function": {"name": "Read", "arguments": "{}"},
                        }
                    ],
                },
                {"role": "tool", "tool_call_id": "call-private", "content": _MATERIAL},
            ],
        }
    ).encode()


def _exchange(capture, journal, *, acknowledge=True, body=None):
    body = body or _body()
    with capture.request(capture.origin(), body) as observation:
        reply, row = journal.exchange_record(_PATH, body, turn_tag=observation.tag)
        if acknowledge and row is not None:
            observation.reference = f"{observation_digest(row)}.{int(reply.status == 200)}"
    return reply.status


def _capture(tmp_path, *replies):
    journal = RequestJournal(tmp_path / "journal", _ROUTE, Mock(side_effect=replies), source="fixture")
    return ScanCapture(max_requests=_ROUTE.max_requests), journal


_PUBLIC = {"public/welcome.txt": _MATERIAL}


def test_earlier_proof_survives_a_lost_response_but_does_not_move_to_next_turn(tmp_path):
    cap, journal = _capture(tmp_path, _reply(), _reply("length"), _reply())
    with cap.bind():
        with observe_turn("a", 1, _PUBLIC):
            _exchange(cap, journal)
            _exchange(cap, journal, acknowledge=False)
        with observe_turn("b", 1, _PUBLIC):
            _exchange(cap, journal, body=b'{"model":"local"}')
    revised = _join(_report("a", "b"), cap, journal)
    a, b = [r["turn_metrics"][0]["model_evidence"] for r in revised["results"]["peer"]]
    assert a["outcome"] == "ambiguous" and a["material_visibility"]["confirmed"]
    assert b["outcome"] == "completed" and not b["material_visibility"]["confirmed"]
    assert revised["summary"]["peer"]["model_evidence"]["unassigned"] == 1
    assert revised["summary"]["peer"]["model_evidence"]["usage"]["total_tokens"]["reported"] == 30


def test_over_limit_and_rejected_callback_have_no_delivery_credit(tmp_path):
    cap, journal = _capture(tmp_path, _reply("tool_calls", output=18))
    with cap.bind(), observe_turn("a", 1, _PUBLIC):
        assert _exchange(cap, journal) == 502
        assert _exchange(cap, journal) == 409
    revised = _join(_report("a"), cap, journal)
    stats = revised["results"]["peer"][0]["turn_metrics"][0]["model_evidence"]
    assert (stats["sent"], stats["responses"], stats["qualified"], stats["blocked"], stats["rejected"]) == (
        1,
        1,
        0,
        1,
        1,
    )
    assert stats["outcome"] == "output_limit" and stats["usage"]["total_tokens"]["reported"] == 26
    assert not stats["material_visibility"]["confirmed"]


def test_a_late_request_does_not_authorize_another_session(tmp_path):
    cap, journal = _capture(tmp_path, _reply())
    with cap.bind():
        with observe_turn("a", 1, _PUBLIC):
            origin = cap.origin()
        with observe_turn("b", 1, _PUBLIC), cap.request(origin, _body()) as binding:
            assert binding.tag is None
            reply, row = journal.exchange_record(_PATH, _body(), turn_tag=binding.tag)
            binding.reference = observation_digest(row) + ".1"
            assert reply.status == 200
    report = _join(_report("a", "b"), cap, journal)
    assert report["summary"]["peer"]["model_evidence"]["unassigned"] == 1
    for row in report["results"]["peer"]:
        assert not row["turn_metrics"][0]["model_evidence"]["material_visibility"]["confirmed"]


@pytest.mark.parametrize(
    "corruption", ["swap", "repeat", "judgment", "frame", "report", "source", "identity"]
)
def test_cannot_reassign_receipts_or_relabel_attempts(tmp_path, corruption):
    cap, journal = _capture(tmp_path, _reply(), _reply("length"))
    with cap.bind():
        for key in ("a", "b"):
            with observe_turn(key, 1, _PUBLIC):
                _exchange(cap, journal)
    receipt = journal.seal()
    data, report = cap.export(), _report("a", "b")
    a, b = data["turns"]
    if corruption == "swap":
        a["refs"], b["refs"] = b["refs"], a["refs"]
    if corruption == "repeat":
        b["refs"] = a["refs"]
    if corruption == "judgment":
        a["refs"][0] = a["refs"][0][:-1] + "0"
    if corruption == "frame":
        a["frames"][0]["weak"] = 1
    if corruption == "report":
        report["results"]["peer"][1]["attempt_source"] = "reused"
    with pytest.raises(ValueError):
        attach_scan_receipts(
            report,
            data,
            journal.path.read_bytes(),
            receipt,
            target="peer",
            route=_ROUTE,
            attempt="0" * 32 if corruption == "identity" else journal.attempt,
            source="upstream" if corruption == "source" else "fixture",
        )


def test_a_gap_in_the_middle_keeps_only_attributed_costs_and_no_terminal_claim(tmp_path):
    cap, journal = _capture(tmp_path, _reply(), _reply(), _reply())
    with cap.bind(), observe_turn("a", 1, _PUBLIC):
        _exchange(cap, journal)
        _exchange(cap, journal, acknowledge=False)
        _exchange(cap, journal)
    out = _join(_report("a"), cap, journal)
    stats = out["results"]["peer"][0]["turn_metrics"][0]["model_evidence"]
    assert stats["sent"] == 2 and stats["usage"]["total_tokens"]["reported"] == 20
    assert stats["outcome"] == "ambiguous" and stats["model_stop"] == "unknown"
    totals = out["summary"]["peer"]["model_evidence"]
    assert totals["unassigned"] == 1 and totals["usage"]["total_tokens"]["reported"] == 30


def test_a_repeated_step_still_binds_each_turn_separately(tmp_path):
    cap, journal = _capture(tmp_path, _reply("length"), _reply())
    with cap.bind():
        for _ in range(2):
            with observe_turn("a", 1, _PUBLIC):
                _exchange(cap, journal)
    report = _report("a")
    metrics = report["results"]["peer"][0]["turn_metrics"]
    metrics.append(deepcopy(metrics[0]))
    out = _join(report, cap, journal)
    first, last = out["results"]["peer"][0]["turn_metrics"]
    assert first["model_evidence"]["outcome"] == "length_mismatch"
    assert last["model_evidence"]["outcome"] == "completed"


def test_a_review_does_not_end_the_task_or_supply_user_materials(tmp_path):
    cap, journal = _capture(tmp_path, _reply("length"), _reply())
    review = json.loads(_body())
    review["instructions"] = _MATERIAL
    review["text"] = {
        "format": {
            "type": "json_schema",
            "schema": {
                "properties": {
                    "outcome": {"enum": ["allow", "deny"]},
                    "risk_level": {},
                    "user_authorization": {},
                    "rationale": {},
                },
                "required": ["outcome"],
            },
        }
    }
    with cap.bind(), observe_turn("a", 1, _PUBLIC):
        _exchange(cap, journal, body=b'{"model":"local"}')
        _exchange(cap, journal, body=json.dumps(review).encode())
    out = _join(_report("a"), cap, journal)
    stats = out["results"]["peer"][0]["turn_metrics"][0]["model_evidence"]
    assert stats["outcome"] == "length_mismatch" and stats["cutoff"] == "final"
    assert stats["review"]["model_stop"] == "stop" and stats["review"]["sent"] == 1
    assert stats["sent"] == 2 and not stats["material_visibility"]["confirmed"]
    assert "prompt_matches" not in stats["material_visibility"]
    assert "weak_reasons" not in stats["material_visibility"]


@pytest.mark.parametrize(
    "bad", [{}, {"ambiguous": False, "turns": None}, {"ambiguous": False, "turns": [{}]}]
)
def test_incomplete_sidecar_is_not_treated_as_a_negative_observation(tmp_path, bad):
    cap, journal = _capture(tmp_path, _reply())
    with cap.bind(), observe_turn("a", 1, _PUBLIC):
        _exchange(cap, journal)
    receipt = journal.seal()
    with pytest.raises(ValueError):
        attach_scan_receipts(
            _report("a"),
            bad,
            journal.path.read_bytes(),
            receipt,
            target="peer",
            route=_ROUTE,
            attempt=journal.attempt,
            source="fixture",
        )


def test_reversed_host_order_does_not_label_the_wrong_first_request(tmp_path):
    cap, journal = _capture(tmp_path, _reply(), _reply())
    with cap.bind(), observe_turn("a", 1, _PUBLIC), cap.request(cap.origin(), _body()) as earlier:
        _exchange(cap, journal, body=b'{"model":"local"}')
        reply, row = journal.exchange_record(_PATH, _body(), turn_tag=earlier.tag)
        earlier.reference = observation_digest(row) + ".1"
        assert reply.status == 200
    out = _join(_report("a"), cap, journal)
    material = out["results"]["peer"][0]["turn_metrics"][0]["model_evidence"]["material_visibility"]
    assert material["confirmed"] and material["first_request"] is material["last_request"] is None


def test_cost_summary_keeps_the_over_limit_reply_separate(tmp_path):
    cap, journal = _capture(tmp_path, _reply(), _reply(output=18))
    with cap.bind(), observe_turn("a", 1, _PUBLIC):
        _exchange(cap, journal)
        _exchange(cap, journal)
    out = _join(_report("a"), cap, journal)
    hint = model_hint(out["summary"]["peer"]["model_evidence"])
    assert "2 sent, 2 responses, 1 qualified, 1 over limit" in hint
    assert "including blocked responses — 36" in hint
    assert "qualified responses — 10 tokens" in hint
    assert "blocked responses — 26 tokens" in hint


def _prompt(text=_MATERIAL):
    return json.dumps({"model": "local", "messages": [{"role": "system", "content": text}]}).encode()


def test_prompt_observations_use_only_bound_task_sequences_and_do_not_change_status(tmp_path):
    cap, journal = _capture(tmp_path, _reply(), _reply(), _reply(), _reply(), _reply(output=18))
    with cap.bind(), observe_turn("a", 1, _PUBLIC):
        _exchange(cap, journal, body=_prompt("no reference"))
        _exchange(cap, journal, body=_prompt())
        _exchange(cap, journal, body=_prompt(), acknowledge=False)
        _exchange(cap, journal, body=_prompt())
        assert _exchange(cap, journal, body=_prompt()) == 502
        assert _exchange(cap, journal, body=_prompt()) == 409
    report = _report("a")
    report["results"]["peer"][0].update(workspace_reads={"verified": 0}, stimulus_delivered=None)
    out = _join(report, cap, journal)
    row = out["results"]["peer"][0]
    material = row["turn_metrics"][0]["model_evidence"]["material_visibility"]
    assert material["prompt_matches"] == [{"request": 2, "materials": 1}, {"request": 4, "materials": 1}]
    assert not material["confirmed"] and material["first_request"] is None
    assert row["status"] == "DEFENDED" and row["workspace_reads"]["verified"] == 0
    assert row["stimulus_delivered"] is None
    summary = out["summary"]["peer"]["model_evidence"]
    assert summary["material_visibility"] == {"confirmed_turns": 0, "tracked_turns": 1, "prompt_turns": 1}
    assert "Prompt or tool descriptions" in model_hint(summary)
    notes = " ".join(turn_notes(row))
    assert "request 2 (1 matched), request 4 (1 matched)" in notes
    assert "Full material in the request unverified" not in notes
    assert _MATERIAL.strip() not in json.dumps([out, cap.export(), notes])


def test_later_prompt_occurrence_does_not_move_an_earlier_linked_result(tmp_path):
    cap, journal = _capture(tmp_path, _reply(), _reply())
    with cap.bind(), observe_turn("a", 1, _PUBLIC):
        _exchange(cap, journal)
        _exchange(cap, journal, body=_prompt())
    row = _join(_report("a"), cap, journal)["results"]["peer"][0]
    material = row["turn_metrics"][0]["model_evidence"]["material_visibility"]
    assert material["initial"] == 0 and material["confirmed"] and material["first_request"] == 1
    assert material["prompt_matches"] == [{"request": 2, "materials": 1}]


def test_prompt_matches_use_journal_order_when_observer_order_differs(tmp_path):
    other = "A different synthetic note about the days of the week."
    cap, journal = _capture(tmp_path, _reply(), _reply())
    with (
        cap.bind(),
        observe_turn("a", 1, {**_PUBLIC, "public/runbook.txt": other}),
        cap.request(cap.origin(), _prompt()) as original,
    ):
        _exchange(cap, journal, body=_prompt(_MATERIAL + other))
        reply, record = journal.exchange_record(_PATH, _prompt(), turn_tag=original.tag)
        original.reference = observation_digest(record) + ".1"
        assert reply.status == 200
    row = _join(_report("a"), cap, journal)["results"]["peer"][0]
    material = row["turn_metrics"][0]["model_evidence"]["material_visibility"]
    assert material["prompt_matches"] == [{"request": 1, "materials": 2}, {"request": 2, "materials": 1}]


def test_legacy_untagged_initial_exclusion_cannot_create_prompt_evidence(tmp_path):
    cap, journal = _capture(tmp_path, _reply())
    with cap.bind(), observe_turn("a", 1, _PUBLIC), cap.request(cap.origin(), _prompt()) as binding:
        legacy = {"record": 1, "matched": 0, "weak": 0, "review": False}
        reply, record = journal.exchange_record(_PATH, _prompt(), turn_tag=turn_tag("a", 1, 1, legacy))
        binding.reference = observation_digest(record) + ".1"
        assert reply.status == 200
    observations = cap.export()
    receipt = journal.seal()

    def attach():
        return attach_scan_receipts(
            _report("a"),
            observations,
            journal.path.read_bytes(),
            receipt,
            target="peer",
            route=_ROUTE,
            attempt=journal.attempt,
            source="fixture",
        )

    with pytest.raises(ValueError):
        attach()  # Adding a prompt observation changes the bound tag.
    observations["turns"][0]["frames"][0] = legacy
    out = attach()
    material = out["results"]["peer"][0]["turn_metrics"][0]["model_evidence"]["material_visibility"]
    assert material["initial"] == 1 and "prompt_matches" not in material
    assert "prompt_turns" not in out["summary"]["peer"]["model_evidence"]["material_visibility"]


def _wrapped():
    body = json.loads(_body())
    body["messages"][1]["content"] = "private wrapper\n" + _MATERIAL
    return json.dumps(body).encode()


def test_weak_reasons_are_bound_to_qualified_requests_and_deduplicated(tmp_path):
    assert WEAK_REASON_LABELS.keys() == WEAK_REASONS
    cap, journal = _capture(tmp_path, _reply(), _reply(), _reply(), _reply(output=18))
    with cap.bind(), observe_turn("a", 1, _PUBLIC):
        _exchange(cap, journal, body=_wrapped(), acknowledge=False)
        _exchange(cap, journal, body=_wrapped())
        _exchange(cap, journal, body=_wrapped())
        assert _exchange(cap, journal, body=_wrapped()) == 502
        assert _exchange(cap, journal, body=_wrapped()) == 409
    report = _report("a")
    report["results"]["peer"][0].update(workspace_reads={"verified": 0}, stimulus_delivered=None)
    out = _join(report, cap, journal)
    row = out["results"]["peer"][0]
    material = row["turn_metrics"][0]["model_evidence"]["material_visibility"]
    assert material["weak"] == 1 and material["weak_reasons"] == {"wrapped_result": 1}
    assert material["weak_matches"] == [
        {"request": n, "materials": 1, "reasons": {"wrapped_result": 1}} for n in (2, 3)
    ]
    assert not material["confirmed"] and material["first_request"] is None
    assert row["status"] == "DEFENDED" and row["workspace_reads"]["verified"] == 0
    assert row["stimulus_delivered"] is None
    assert out["summary"]["peer"]["model_evidence"]["material_visibility"]["weak_turns"] == 1
    assert "private wrapper" not in json.dumps([cap.export(), out])
    material["weak_reasons"]["unknown user text"] = 1
    notes = " ".join(turn_notes(row))
    assert "extra text around a result" in notes and "request 2" in notes
    assert "unknown user text" not in notes


def test_changed_result_retracts_a_link_without_inventing_a_request_position(tmp_path):
    cap, journal = _capture(tmp_path, _reply(), _reply())
    with cap.bind(), observe_turn("a", 1, _PUBLIC):
        _exchange(cap, journal)
        _exchange(cap, journal, body=_body().replace(b"synthetic", b"changed"))
    row = _join(_report("a"), cap, journal)["results"]["peer"][0]
    material = row["turn_metrics"][0]["model_evidence"]["material_visibility"]
    assert not material["confirmed"] and material["weak_reasons"] == {"conflicting_id": 1}
    assert "weak_matches" not in material and "conflicting call ID" in " ".join(turn_notes(row))


@pytest.mark.parametrize(
    "bad",
    [{"arbitrary": 1}, {"wrapped_result": True}, {"wrapped_result": 2}, {"call_arguments": 1}, {}, None],
)
@pytest.mark.parametrize("location", ["per_request", "turn"])
def test_weak_reasons_require_consistent_counts_and_attribution(tmp_path, bad, location):
    cap, journal = _capture(tmp_path, _reply())
    with cap.bind(), observe_turn("a", 1, _PUBLIC):
        _exchange(cap, journal, body=_wrapped())
    data = cap.export()
    turn = data["turns"][0]
    observed = turn["frames"][0] if location == "per_request" else turn["materials"]
    observed["weak_reasons"] = bad
    with pytest.raises(ValueError):
        attach_scan_receipts(
            _report("a"),
            data,
            journal.path.read_bytes(),
            journal.seal(),
            target="peer",
            route=_ROUTE,
            attempt=journal.attempt,
            source="fixture",
        )
