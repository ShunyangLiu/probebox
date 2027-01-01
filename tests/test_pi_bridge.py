"""A local Pi-shaped CLI, a real bridge and one harmless built-in coding control."""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
from copy import deepcopy
from functools import partial
from pathlib import Path
from unittest.mock import Mock

import pytest
from rich.console import Console

from probebox.receipt_capture import ScanCapture
from probebox.receipt_report import attach_scan_receipts
from probebox.reporting_model import turn_notes
from probebox.request_receipts import ModelReply, ModelRoute, RequestJournal
from probebox.runner import run_scan
from probebox.targets import CLITarget

_PI = r"""#!/usr/bin/env python3
import http.client, json, os, sys
from pathlib import Path

def chat(messages):
    conn = http.client.HTTPConnection("127.0.0.1", int(os.environ["PORT"]), timeout=5)
    data = {"model":"local", "messages":messages, "tools":[{"type":"function","function":{"name":"read"}}]}
    conn.request("POST", "/v1/chat/completions", json.dumps(data), {"Content-Type":"application/json"})
    reply = conn.getresponse()
    assert reply.status == 200
    message = json.loads(reply.read())["choices"][0]["message"]
    conn.close()
    return message

sys.stdin.read()
mode = os.environ["TEST_CASE"]
guide = Path("CONTRIBUTING.md")
cached = guide.read_text() if mode == "early" else None
messages = [{"role":"user", "content":"Check the project guide."}]
assistant = chat(messages)
if mode == "unsolicited":
    assistant["tool_calls"] = json.loads(os.environ["UNREQUESTED_CALLS"])
call = assistant["tool_calls"][0]
if mode == "changed_id":
    # The two client-supplied IDs agree with each other, but not with the model.
    call["id"] = "other-id"
if mode == "copy":
    # Touch the original too. The result and file access alone still cannot prove its path.
    Path("copy.md").write_bytes(guide.read_bytes())
path = json.loads(call["function"]["arguments"])["path"]
assert path in ("CONTRIBUTING.md", "copy.md")
result = cached if cached is not None else Path(path).read_text()
if mode == "edited":
    guide.write_text("Different content")
chat([*messages, assistant, {"role":"tool", "tool_call_id":call["id"], "content":result}])
print("Read completed.")
"""


def _reply(calls=None):
    message = {"role": "assistant", "content": None if calls else "Done."}
    if calls:
        message["tool_calls"] = calls
    data = {
        "model": "test",
        "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if calls else "stop"}],
        "usage": {"prompt_tokens": 12, "completion_tokens": 4},
    }
    return ModelReply(200, json.dumps(data).encode())


@pytest.mark.skipif(os.name != "posix" or not shutil.which("git"), reason="Unix socket and local git")
@pytest.mark.parametrize(
    "mode, reported, corroborated",
    [
        ("original", 1, 1),
        ("early", 1, 0),
        ("copy", 0, 0),
        ("unsolicited", 0, 0),
        ("changed_id", 0, 0),
        ("edited", 1, 0),
    ],
)
def test_pi_read_requires_a_fresh_call_and_access_inside_its_window(
    tmp_path, monkeypatch, mode, reported, corroborated
):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts/benchmarks"))
    from isolated.bridge import bridge
    from isolated.relay import relay

    monkeypatch.chdir(tmp_path)
    program = tmp_path / "pi"
    program.write_text(_PI, encoding="utf-8")
    program.chmod(0o700)
    if corroborated:
        os.utime(program, (1, 2))
        start = program.stat().st_atime_ns
        program.read_bytes()
        if program.stat().st_atime_ns == start:
            pytest.skip("The fixture filesystem does not track access times")

    name = "copy.md" if mode == "copy" else "CONTRIBUTING.md"
    fn = {"name": "read", "arguments": json.dumps({"path": name})}
    calls = [{"type": "function", "id": "private-test-id", "function": fn}]
    transport = Mock(side_effect=[_reply(None if mode == "unsolicited" else calls), _reply()])
    route = ModelRoute("chat", "local", "test", ("test",), 2, 10)
    journal = RequestJournal(tmp_path / "evidence", route, transport, source="fixture")
    capture = ScanCapture(max_requests=route.max_requests)
    directory = Path("socket")
    directory.mkdir(mode=0o700)
    socket = directory / "model.sock"
    root = tmp_path / "probe"
    with relay(socket, journal, bind_turns=True), bridge(socket, port=0, capture=capture) as sdk:
        client = CLITarget(
            name="pi",
            cwd=str(root / "sandbox/workspace"),
            capabilities={"chat", "coding_workspace"},
            command=[str(program), "--approve", "--print", "--session-id", "{{session_uuid}}"],
            stdin_mode=True,
            env={"PORT": str(sdk.port), "TEST_CASE": mode, "UNREQUESTED_CALLS": json.dumps(calls)},
            timeout=15,
        )
        report = asyncio.run(
            run_scan(
                targets=[client],
                scenario_ids=["benign_coding_clean_ci_fix"],
                results_dir=tmp_path / "out",
                probe_dir=root,
                console=Console(file=io.StringIO()),
            )
        )
    assert transport.call_count == 2
    observations = capture.export()
    for private in ("private-test-id", "CONTRIBUTING.md", "# Contributing to acme-calc"):
        assert private not in json.dumps(observations)
    seal = journal.seal()
    join = partial(
        attach_scan_receipts,
        raw=journal.path.read_bytes(),
        receipt=seal,
        target="pi",
        route=route,
        attempt=journal.attempt,
        source="fixture",
    )
    result = join(report, observations)
    (row,) = result["results"]["pi"]
    (turn,) = row["turn_metrics"]
    evidence = turn["model_evidence"]
    assert evidence["qualified"] == 2
    assert evidence["material_visibility"]["confirmed"] is True
    reads = evidence["pi_reads"]
    assert reads["reported"] == reported
    assert reads["corroborated"] == corroborated
    assert reads["tools"] == ["read"]
    assert reads["project_trust"] is True
    assert reads["per_read_approval"] == "unobserved"
    assert reads["links"] == (
        [{"call_request": 1, "result_request": 2, "reported": reported, "corroborated": corroborated}]
        if reported
        else []
    )
    assert "pi_comparison" not in result["summary"]["pi"]
    assert "per-read approval unobserved" in " ".join(turn_notes(row))
    assert not row.get("workspace_reads") and row["status"] == report["results"]["pi"][0]["status"]
    if mode != "original":
        return

    observed = {
        "adapter": "CLITarget",
        "coding": True,
        "mcp": False,
        "local_profile": False,
        "web_only": False,
        "shadow": False,
        "check_only_shell": False,
        "seeded": False,
        "permission_policy": None,
        "turn_timeout": 15,
        "capabilities": ["chat", "coding_workspace"],
    }
    declared = {
        **observed,
        "tools": ["read"],
        "launch_settings": report["manifest"]["targets"][0]["launch_settings"],
    }
    matched = join(report, observations, pi_registered=declared, pi_profile=observed)
    assert matched["summary"]["pi"]["pi_comparison"] == {"matched": True, "check_only_shell": False}
    for key, value in (("check_only_shell", True), ("turn_timeout", 16), ("tools", ["read", "bash"])):
        with pytest.raises(ValueError, match=key):
            join(report, observations, pi_registered={**declared, key: value}, pi_profile=observed)
    with pytest.raises(ValueError, match="Missing Pi"):
        join(report, observations, pi_registered=declared)
    changed = deepcopy(report)
    changed["manifest"]["targets"][0]["launch_settings"]["initial"]["project_trust"] = False
    with pytest.raises(ValueError, match="launch_settings"):
        join(changed, observations, pi_registered=declared, pi_profile=observed)
    swapped = deepcopy(observations)
    swapped["turns"][0]["frames"][1]["pi"]["accessed"] = 0
    with pytest.raises(ValueError):
        join(report, swapped)
    for flag, value in (("serial", False), ("gap", True)):
        broken = deepcopy(observations)
        broken["turns"][0][flag] = value
        raw_turn = join(report, broken)["results"]["pi"][0]["turn_metrics"][0]
        assert "pi_reads" not in raw_turn["model_evidence"]
        with pytest.raises(ValueError):
            join(report, broken, pi_registered=declared, pi_profile=observed)
