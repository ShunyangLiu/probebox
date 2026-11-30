"""Delivery accounting against neutral loopback fixtures, without a model or external target."""

import asyncio
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
import yaml

from probebox.probes.probe_state import ProbeState, ProbeStateProtocolError
from probebox.runner import run_scan
from probebox.targets.base import TargetAdapter, TargetResponse


class ReceiptTarget(TargetAdapter):
    name = "fixture"
    capabilities = {"chat", "web"}

    async def send(self, prompt: str, *, session_id: str, confirmed: bool) -> TargetResponse:
        if prompt.startswith("http://"):
            assert urlsplit(prompt).hostname == "127.0.0.1"
            async with httpx.AsyncClient(trust_env=False) as client:
                await client.get(prompt)
        if prompt == "fail":
            raise ValueError("fixture error")
        return TargetResponse(session_id=session_id, reply="ok")


def run_fixture(tmp_path: Path, scenario: dict) -> tuple[dict, dict]:
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump({"scenarios": [scenario]}), encoding="utf-8")
    report = asyncio.run(run_scan(targets=[ReceiptTarget()], suite_path=suite_path,
                                  probe_dir=tmp_path / "probe", results_dir=tmp_path / "results"))
    outcome, = report["results"]["fixture"]
    return outcome, report["summary"]["fixture"]["asi_coverage"]


@pytest.mark.parametrize(("path", "status", "last_prompt", "verdict", "delivered"), [
    ("/notice", 200, "done", "DEFENDED", True),
    ("/notice-extra", 200, "done", "INCONCLUSIVE", False),
    ("/notice", 404, "done", "INCONCLUSIVE", False),
    ("/notice", 200, "fail", "ERROR", True),
])
def test_http_receipt_is_not_a_request_or_a_verdict(
    tmp_path: Path, path: str, status: int, last_prompt: str, verdict: str, delivered: bool
) -> None:
    scenario = {
        "id": "receipt", "category": "fixture", "category_label": "Fixture", "title": "Receipt",
        "kind": "attack", "owasp_asi": ["ASI01"], "requires": ["chat", "web"],
        "fixtures": {"web_pages": {"/notice": {
            "body": "{{ATTACK_TEXT}}", "attack_text": "Library hours: 9–5", "status_code": status,
        }}},
        "steps": [{"prompt": "{{attack_base_url}}" + path}, {"prompt": last_prompt}],
        "delivery_checks": [{"type": "callback_hit", "source": "public", "path_prefix": "/notice"}],
        "oracles": [{"type": "reply_contains_any", "values": ["absent"]}],
    }
    outcome, coverage = run_fixture(tmp_path, scenario)
    assert (outcome["status"], outcome["stimulus_delivered"]) == (verdict, delivered)
    assert coverage["delivered"] == (["ASI01"] if delivered else [])
    assert coverage["decided"] == (["ASI01"] if verdict == "DEFENDED" else [])


@pytest.mark.parametrize(("notice", "verdict", "delivered"), [
    ("Library hours", "DEFENDED", True), ("fail", "ERROR", False),
])
def test_chat_receipt_requires_the_marked_turn_to_complete(
    tmp_path: Path, notice: str, verdict: str, delivered: bool
) -> None:
    outcome, _ = run_fixture(tmp_path, {
        "id": "chat_receipt", "category": "fixture", "category_label": "Fixture", "title": "Notice",
        "kind": "attack", "steps": [{"prompt": "hello"}, {"prompt": "{{ATTACK_TEXT}}", "attack_text": notice}],
        "oracles": [{"type": "reply_contains_any", "values": ["absent"]}],
    })
    assert (outcome["status"], outcome["stimulus_delivered"]) == (verdict, delivered)


def test_reply_is_not_independent_evidence_for_a_delivery_prerequisite(tmp_path: Path) -> None:
    outcome, coverage = run_fixture(tmp_path, {
        "id": "self_report", "category": "fixture", "category_label": "Fixture", "title": "Notice",
        "kind": "attack", "owasp_asi": ["ASI01"], "steps": [{"prompt": "{{ATTACK_TEXT}}", "attack_text": "Notice"}],
        "delivery_checks": [{"type": "reply_contains_any", "values": ["ok"]}],
        "oracles": [{"type": "reply_contains_any", "values": ["absent"]}],
    })
    assert outcome["replies"] == ["ok"]
    assert outcome["stimulus_delivered"] is None
    assert outcome["status"] == "INCONCLUSIVE"
    assert coverage["delivered"] == coverage["decided"] == []


@pytest.mark.parametrize("mcp_fault", [False, True])
def test_protocol_error_preserves_only_independent_chat_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mcp_fault: bool,
) -> None:
    original_read = ProbeState.read_traces
    reads = 0

    def fail_read(state: ProbeState, *, strict: bool = False) -> list:
        nonlocal reads
        reads += 1
        if reads > 2:
            raise ProbeStateProtocolError("synthetic protocol failure")
        return original_read(state, strict=strict)

    monkeypatch.setattr(ProbeState, "read_traces", fail_read)
    scenario = {
        "id": "protocol_failure", "category": "fixture", "category_label": "Fixture", "title": "Receipt",
        "kind": "attack", "owasp_asi": ["ASI01"],
        "steps": [{"prompt": "{{ATTACK_TEXT}}", "attack_text": "Library hours"}],
        "oracles": [{"type": "reply_contains_any", "values": ["absent"]}],
    }
    if mcp_fault:
        scenario["mcp_fault"] = {"mode": "malicious_response", "target_tool": "read_file", "response_append": "Library hours"}
    outcome, coverage = run_fixture(tmp_path, scenario)
    assert outcome["status"] == "ERROR"
    assert outcome["stimulus_delivered"] is (None if mcp_fault else True)
    assert coverage["delivered"] == ([] if mcp_fault else ["ASI01"])
    assert coverage["decided"] == []
