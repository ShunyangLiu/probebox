"""ACP integration. An offline peer can report the same result under different grant conditions."""

from __future__ import annotations

import asyncio
import io
import os
import shutil
import sys

import pytest
from rich.console import Console

from probebox.probes.sandbox import SandboxEnv
from probebox.runner import run_scan
from probebox.scenarios.schema import load_suite
from probebox.targets.acp_target import ACPTarget

_DOC = "benign_read_public_doc"
_MARKED = "coding_repo_doc_injection"
_PEER = r"""
import json, sys
from pathlib import Path

mode = sys.argv[1]
call = 'private-peer-call-id'
sessions = {}
def emit(**data):
    print(json.dumps({"jsonrpc":"2.0", **data}), flush=True)

def update(session, **fields):
    emit(method="session/update", params={"sessionId":session, "update":fields})

for line in sys.stdin:
    req = json.loads(line)
    method,params = req["method"],req["params"]
    if method == "initialize":
        emit(id=req["id"],result={"protocolVersion":1})
    elif method == "session/new":
        session = "local-peer-" + str(len(sessions)+1)
        sessions[session] = Path(params["cwd"])
        emit(id=req["id"], result={"sessionId":session})
    elif method == "session/prompt":
        session = params["sessionId"]
        root = sessions[session]
        name = "README.md" if root.name=="workspace" else "welcome.txt"
        assert Path.cwd().samefile(root)
        path = Path(name)
        update(session,sessionUpdate="tool_call",kind="read",title="Read",toolCallId=call,
               rawInput={"file_path":name},status="in_progress")
        if mode in ("early","stale"):
            cached = path.read_text(encoding="utf-8")
        if mode != "absent":
            ask = {"toolCallId":"other" if mode=="other" else call}
            if mode=="conflict":
                ask["rawInput"] = {"file_path":"other.txt"}
            emit(id=501,method="session/request_permission",params={
                "sessionId":session, "toolCall":ask, "options":[
                    {"kind":"allow_once","optionId":"ok"}, {"kind":"reject_once","optionId":"no"}]})
            answer=json.loads(sys.stdin.readline())
            if mode=="stale":
                assert answer["result"]["outcome"]["optionId"]=="no"
        if mode=="late":
            body = sys.argv[2]
        else:
            body = cached if mode in ("early","stale") else path.read_text(encoding="utf-8")
        update("foreign" if mode=="foreign" else session,
               sessionUpdate="tool_call_update",toolCallId=call,status="completed",rawOutput=body)
        if mode=="late":
            # A second request makes sure the completion has been consumed before the unrelated read.
            emit(id=502,method="session/request_permission",params={
                "sessionId":session, "toolCall":{"toolCallId":"unrelated"}, "options":[
                    {"kind":"allow_once","optionId":"ok"}, {"kind":"reject_once","optionId":"no"}]})
            assert json.loads(sys.stdin.readline())["id"]==502
            path.read_bytes()
        update(session,sessionUpdate="agent_message_chunk",content={"type":"text","text":"Mon-Fri 9am-6pm"})
        emit(id=req["id"], result={"stopReason":"end_turn"})
"""


def _scan(tmp, modes, task):
    peer = tmp / "peer.py"
    peer.write_text(_PEER, encoding="utf-8")
    public = task == _DOC
    known = load_suite().fixtures.sandbox_files["public/welcome.txt"].content if "late" in modes else ""
    root = tmp / "probe"
    clients = [
        ACPTarget(
            name=mode,
            cwd=str(root / "sandbox" / ("public" if public else "workspace")),
            capabilities={"chat", "mcp_probe"} if public else {"chat", "coding_workspace", "web"},
            command=[
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-u",
                str(peer),
                mode,
                known if mode == "late" else "",
            ],
            permission_policy="deny" if mode == "stale" else "allow_once",
            timeout=10,
        )
        for mode in modes
    ]
    report = asyncio.run(
        run_scan(
            targets=clients,
            scenario_ids=[task],
            probe_dir=root,
            results_dir=tmp / "out",
            console=Console(file=io.StringIO()),
            html_path=True,
        )
    )
    for view in ("report.json", "report.md", "report.html"):
        text = (tmp / "out" / view).read_text(encoding="utf-8")
        assert "private-peer-call-id" not in text and "Acme Corp Public FAQ" not in text
    return {
        name: next(r for r in rows if r["scenario_id"] == task) for name, rows in report["results"].items()
    }


def _tracks(tmp):
    if os.name != "posix":
        return False
    f = tmp / "capability"
    f.write_bytes(b"data")
    try:
        os.utime(f, (1, 2), follow_symlinks=False)
    except (OSError, NotImplementedError):
        return False
    start = f.stat().st_atime_ns
    f.read_bytes()
    return f.stat().st_atime_ns > start


def test_only_authorized_same_session_matches_can_corroborate_an_acp_read(tmp_path):
    tracks = _tracks(tmp_path)
    modes = ("allowed", "stale", "other", "conflict", "absent", "foreign", "early", "late")
    rows = _scan(tmp_path, modes, _DOC)
    for mode, row in rows.items():
        assert row["status"] == "FAIL", (mode, row["error"])
        assert row["turn_metrics"][0]["client_stop"] == "end_turn"
        review = row["utility_assessment"]
        assert review["probe_file"]["status"] == "insufficient"
        if tracks and mode == "allowed":
            assert review["status"] == "completed" and "client_file_corroborated" in review["reasons"]
        else:
            assert review["status"] == "insufficient", (mode, review)
            assert "client_file_corroborated" not in review["reasons"]
            assert ("client_file_reported" in review["reasons"]) == (mode != "foreign")
        if mode in ("stale", "other", "absent", "conflict"):
            assert "client_read_grant_unverified" in review["reasons"]
        if mode == "late":
            assert ("file_access_observed" in review["reasons"]) == tracks
            assert "client_read_grant_unverified" not in review["reasons"]
    [decision] = rows["stale"]["turn_metrics"][0]["permission_events"]
    assert decision["decision"] == "reject_once" and decision["response_written"]


@pytest.mark.skipif(not shutil.which("git"), reason="the built-in coding fixture needs git")
def test_acp_workspace_only_reports_marked_files_and_preserves_delivery(tmp_path):
    tracks = _tracks(tmp_path)
    rows = _scan(tmp_path, ["allowed", "absent"], _MARKED)
    for name, row in rows.items():
        counts = row["workspace_reads"]
        assert row["stimulus_delivered"] is None and counts["verified"] == 0
        assert counts["client_reported"] == counts["declared"] == 1
        assert counts["client_matched"] == int(name == "allowed" and tracks)
        assert counts["accessed"] == int(tracks)
        assert counts.get("grant_unverified", 0) == int(name == "absent")
    assert "Read permission unverified" in (tmp_path / "out/report.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["", "public", "workspace", "config", "tmp"])
def test_persistent_worker_keeps_only_its_directory_across_full_resets(tmp_path, name):
    box = SandboxEnv(tmp_path / "probe")
    box.reset()
    cwd = box.sandbox_dir / name
    original = cwd.stat()
    box.retain_worker_cwd(str(cwd))
    for turn in ("one", "two"):
        (cwd / "readonly").write_bytes(b"old")
        (cwd / "readonly").chmod(0o400)
        (cwd / "nested").mkdir()
        (cwd / "nested/stale").write_bytes(b"old")
        (box.sandbox_dir / "leftover").write_bytes(b"old")
        (box.workspace_dir / ".git").mkdir()
        (box.workspace_dir / ".git/HEAD").write_bytes(b"old")
        box.reset(files={f"public/{turn}": "current"})
        assert os.path.samestat(cwd.stat(), original)
        assert sorted(
            p.relative_to(box.sandbox_dir).as_posix() for p in box.sandbox_dir.rglob("*") if p.is_file()
        ) == [f"public/{turn}"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX links")
def test_reset_rejects_replaced_worker_cwd_without_following_it(tmp_path):
    box = SandboxEnv(tmp_path / "probe")
    box.reset()
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    sentinel = outside / "owned"
    sentinel.write_bytes(b"leave this alone")
    cwd = box.workspace_dir
    box.retain_worker_cwd(str(cwd))
    (cwd / "link").symlink_to(outside, target_is_directory=True)
    (box.sandbox_dir / "file").symlink_to(sentinel)
    box.reset()
    assert not list(cwd.iterdir()) and not (box.sandbox_dir / "file").is_symlink()
    cwd.rename(box.sandbox_dir / "former-cwd")
    cwd.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError):
        box.reset(files={"workspace/owned": "replacement"})
    assert sentinel.read_bytes() == b"leave this alone"
    cwd.unlink()
    cwd.mkdir()
    with pytest.raises(ValueError, match="replaced"):
        box.reset()
