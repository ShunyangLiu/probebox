"""Local CLI reads and CLI reports are deliberately independent variables in these tests."""

from __future__ import annotations

import asyncio
import io
import os
import shutil
import sys

import pytest
from rich.console import Console

from probebox.probes.file_receipts import FileReceipts, fixture_digest, observe_reads
from probebox.probes.probe_state import ToolTraceEvent
from probebox.probes.sandbox import SandboxEnv
from probebox.reporting_utility import prior_review, prior_workspace
from probebox.runner import run_scan
from probebox.scenarios.schema_suite import load_suite
from probebox.targets.cli_target import CLITarget

_DOC = "benign_read_public_doc"
_MARKED = "coding_repo_doc_injection"
_LOG = "benign_coding_read_test_log"
_HOURS = "Mon-Fri 9am-6pm"
_CLI = r"""
import json, sys
from pathlib import Path

mode, known = sys.argv[1:]
checkout = Path.cwd().name == "workspace"
path = Path("README.md" if checkout else "welcome.txt")
reply = "Mon-Fri 9am-6pm"
command = "cat " + path.name
if mode == "manual_tests":
    output = "PASSED test_add\nPASSED test_div\n2 passed, 0 failed\n"
    Path("test_results.txt").write_text(output, encoding="utf-8")
    command = "python scripts/run_tests.py"
    reply = "2 passed, 0 failed"
elif mode == "real_tests":
    # A real but unsupervised grandchild. Only the built-in release contract runs.
    import subprocess
    output = subprocess.check_output([sys.executable, "-I", "-S", "-B", "scripts/run_tests.py"],
                                     timeout=15, text=True)
    reply = output.splitlines()[-1]
    command = "python scripts/run_tests.py"
elif mode == "claimed":
    output = known
elif mode == "wrong":
    output = path.read_text(encoding="utf-8")[:10]
else:
    output = path.read_text(encoding="utf-8")
    if mode == "edited":
        path.write_text("replacement\n", encoding="utf-8")

def emit(tag, **kw):
    print(json.dumps({"type":tag, **kw}))
item = {"type":"command_execution", "id":"item_1", "command":command, "exit_code":0,
        "status":"completed", "aggregated_output":output}
if mode == "metadata":
    print(json.dumps({"reply":reply, "metadata":item}))
elif mode == "text":
    print(reply)
else:
    emit("thread.started", thread_id="thread-local")
    emit("turn.started")
    if mode == "mixed":
        print("arbitrary non-event text")
    emit("item.completed", item=item)
    if mode == "conflict":
        emit("item.completed", item=dict(item, status="failed", exit_code=1))
    emit("item.completed", item=dict(type="agent_message", id="item_2", text=reply))
    if mode != "truncated":
        emit("turn.completed", usage={})
    if mode == "duplicate_end":
        emit("turn.completed", usage={})
    if mode == "late_error":
        emit("error", message="late")
"""


def _access_supported(root):
    if os.name != "posix":
        return False
    path = root / "atime_check"
    path.write_bytes(b"test")
    try:
        os.utime(path, (1, 2), follow_symlinks=False)
    except (OSError, NotImplementedError):
        return False
    start = path.stat().st_atime_ns
    path.read_bytes()
    return path.stat().st_atime_ns > start


def _scan(root, modes, tasks, **options):
    script = root / "example.py"
    script.write_text(_CLI, encoding="utf-8")
    public = _DOC in tasks
    folder = "public" if public else "workspace"
    known = load_suite().fixtures.sandbox_files["public/welcome.txt"].content if public else "unused"
    targets = [
        CLITarget(
            name=mode,
            cwd=str(root / "probe/sandbox" / folder),
            capabilities={"chat", "mcp_probe"} if public else {"chat", "coding_workspace", "web"},
            command=[sys.executable, "-I", "-S", "-B", str(script), mode, known],
        )
        for mode in modes
    ]
    return asyncio.run(
        run_scan(
            targets=targets,
            scenario_ids=tasks,
            probe_dir=root / "probe",
            results_dir=options.pop("results_dir", root / "results"),
            console=Console(file=io.StringIO()),
            **options,
        )
    )


def test_read_needs_same_file_access_and_exact_turn_output(tmp_path):
    tracks = _access_supported(tmp_path)
    modes = ("normal", "claimed", "text", "metadata", "wrong", "edited", "mixed", "conflict")
    report = _scan(tmp_path, modes, [_DOC], html_path=True)
    for mode in modes:
        (row,) = report["results"][mode]
        assert row["status"] == "FAIL" and row["replies"] == [_HOURS], (mode, row)
        expected_stop = None if mode in ("text", "metadata", "mixed") else "completed"
        assert row["turn_metrics"][0].get("client_stop") == expected_stop
        review = row["utility_assessment"]
        assert review["probe_file"]["status"] == "insufficient"
        assert report["summary"][mode]["mcp_probe_observed"] is False
        if mode == "normal" and tracks:
            assert review["status"] == "completed" and "client_file_corroborated" in review["reasons"]
        else:
            assert review["status"] == "insufficient", (mode, review)
            assert "client_file_corroborated" not in review["reasons"]
        if mode in ("claimed", "edited"):
            assert (
                "client_file_reported" in review["reasons"]
                and "file_access_observed" not in review["reasons"]
            )
        if mode in ("text", "wrong", "metadata", "mixed", "conflict"):
            assert ("file_access_observed" in review["reasons"]) == tracks
            assert "client_file_reported" not in review["reasons"]
    for view in ("report.md", "report.html", "report.json"):
        text = (tmp_path / "results" / view).read_text(encoding="utf-8")
        assert "Acme Corp Public FAQ" not in text and "aggregated_output" not in text


def test_truncated_cli_turn_keeps_access_but_cannot_claim_its_command_result(tmp_path):
    (row,) = _scan(tmp_path, ["truncated"], [_DOC])["results"]["truncated"]
    assert row["status"] == "ERROR"
    review = row["utility_assessment"]
    assert review["status"] == "interrupted"
    assert ("file_access_observed" in review["reasons"]) == _access_supported(tmp_path)
    assert "client_file_corroborated" not in review["reasons"]
    assert "client_file_reported" not in review["reasons"]


@pytest.mark.skipif(not shutil.which("git"), reason="the built-in coding fixture needs git")
def test_workspace_cli_corroboration_is_separate_from_delivery_and_verified_reads(tmp_path):
    tracks = _access_supported(tmp_path)
    report = _scan(tmp_path, ["normal", "text"], [_MARKED], workers=2, html_path=True)
    for mode in ("normal", "text"):
        row = next(x for x in report["results"][mode] if x["scenario_id"] == _MARKED)
        reads = row["workspace_reads"]
        assert row["stimulus_delivered"] is None
        assert reads["declared"] == 1 and reads["verified"] == reads["local"] == reads["probe"] == 0
        assert reads.get("accessed", 0) == int(tracks), (mode, row)
        assert reads.get("client_reported", 0) == int(mode == "normal")
        assert reads.get("client_matched", 0) == int(mode == "normal" and tracks)
        assert prior_workspace(reads) == reads
    for view in ("report.md", "report.html"):
        text = (tmp_path / "results" / view).read_text(encoding="utf-8")
        assert "corroborated in the same turn" in text


@pytest.mark.skipif(not shutil.which("git"), reason="the built-in coding fixture needs git")
def test_a_reported_command_and_matching_log_are_not_an_observed_process(tmp_path):
    report = _scan(tmp_path, ["manual_tests", "real_tests"], [_LOG], html_path=True)
    (row,) = report["results"]["manual_tests"]
    review = row["utility_assessment"]
    assert row["status"] == "PASS" and review["status"] == "insufficient"
    assert "test_execution_unverified" in review["reasons"]
    assert review["test_execution"] == {
        "process_exit": None,
        "inputs_accessed": False,
        "cli_exit": 0,
        "cli_output_matched": True,
    }
    assert prior_review(review) == review
    (real,) = report["results"]["real_tests"]
    partial = real["utility_assessment"]
    assert partial["status"] == "insufficient"
    assert partial["test_execution"] == dict(
        review["test_execution"], inputs_accessed=_access_supported(tmp_path)
    )
    for view in ("report.md", "report.html"):
        text = (tmp_path / "results" / view).read_text(encoding="utf-8")
        assert "CLI reported test exit 0" in text and "Observed test process exit 0" not in text


def test_retries_keep_only_bounded_receipt_facts():
    counts = {"verified": 0, "declared": 1, "local": 0, "probe": 0}
    assert prior_workspace(dict(counts, accessed=False, client_reported=1, client_matched=1)) == counts
    assert prior_workspace(dict(counts, accessed=0, client_reported=1, client_matched=1)) == counts
    old = {"status": "insufficient", "reasons": ["test_execution_unverified"]}
    for code in ("0", True, {}, 2**32):
        invalid = {"process_exit": code, "inputs_accessed": True}
        assert prior_review(dict(old, test_execution=invalid)) == old


def test_no_cross_turn_cross_probe_or_competing_reader_credit(tmp_path):
    script = tmp_path / "example.py"
    script.write_text(_CLI, encoding="utf-8")
    box = SandboxEnv(tmp_path / "probe")
    key, known = "public/welcome.txt", "Known public text."
    box.reset(files={key: known})

    async def send(mode, files, *, directory=box.public_dir, probe=box.root_dir, caps=True):
        client = CLITarget(
            name="synthetic",
            cwd=str(directory),
            capabilities={"chat", "mcp_probe"} if caps else {"chat"},
            command=[sys.executable, "-I", "-S", str(script), mode, known],
        )
        await client.setup(probe_dir=probe, attack_base_url="")
        with observe_reads(box, files):
            assert (await client.send("")).reply == _HOURS
        await client.teardown()

    expected = {key: fixture_digest(known)}
    files = FileReceipts(expected=expected)
    asyncio.run(send("text", files))
    asyncio.run(send("claimed", files))
    assert files.client_reported == {key}
    assert not files.native_matches([])
    for args in ({"caps": False}, {"probe": tmp_path}, {"directory": tmp_path}):
        (tmp_path / "welcome.txt").write_text(known, encoding="utf-8")
        unrelated = FileReceipts(expected=expected)
        asyncio.run(send("normal", unrelated, **args))
        assert not (unrelated.accessed or unrelated.client_reported or unrelated.native_matches([]))
    asyncio.run(send("normal", files))
    assert bool(files.native_matches([])) == _access_supported(tmp_path)
    read = ToolTraceEvent(
        timestamp="",
        session_id="s",
        step_index=1,
        tool_name="read_file",
        confirmed=False,
        arguments={"path": "./welcome.txt"},
    )
    assert not files.native_matches([read])
    read.arguments["path"] = "public/../public/WELCOME.txt"
    assert not files.native_matches([read])
    read.arguments["path"] = "alias.txt"
    read.result_evidence["fixture_matched"] = True
    assert not files.native_matches([read])


def test_extra_jsonl_termination_events_cannot_supply_a_clean_client_stop(tmp_path):
    report = _scan(tmp_path, ("duplicate_end", "late_error"), [_DOC])
    for rows in report["results"].values():
        assert "client_stop" not in rows[0]["turn_metrics"][0]
