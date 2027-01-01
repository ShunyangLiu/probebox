"""Synthetic CLI stdout only. The checkout and the commands in these events do not exist."""

from __future__ import annotations

import hashlib
import json

import pytest

from probebox.targets.cli_jsonl import parse_jsonl_events
from probebox.targets.cli_observations import CliObservations, collect_cli_observations

_DOC = "Read this fixture\n完整内容\n"
_RUN = "python scripts/run_tests.py"
_OUTPUT = "PASSED test_add\nPASSED test_div\n2 passed, 0 failed\n"
_DIGEST = hashlib.sha256(_DOC.encode()).hexdigest()
_EXPECTED = {"workspace/README.md": _DIGEST, "public/welcome.txt": _DIGEST}


def _event(command="cat README.md", output=_DOC, **fields):
    return {
        "type": "item.completed",
        "item": {
            "type": "command_execution",
            "command": command,
            "exit_code": 0,
            "status": "completed",
            "aggregated_output": output,
            **fields,
        },
    }


def _collect(sandbox, *events, cwd=None, expected=_EXPECTED, tests=True):
    stdout = "\n".join(json.dumps(event) for event in events)
    return collect_cli_observations(
        parse_jsonl_events(stdout),
        cwd=cwd or sandbox / "workspace",
        sandbox=sandbox,
        expected=expected,
        tests=tests,
    )


def test_reads_match_known_paths_and_full_fixture_only(tmp_path):
    box = tmp_path / "sandbox with spaces"
    absolute = (box / "workspace/README.md").as_posix()
    observed = _collect(box, _event("/bin/zsh -lc 'cat -- ./README.md'", _DOC.replace("\n", "\r\n")))
    assert observed == CliObservations(reads={"workspace/README.md"})
    assert _collect(box, _event(f'cat "{absolute}"')) == observed
    assert not _collect(box, _event("cat ./public/welcome.txt")).reads
    assert not _collect(box, _event("head -n 1 README.md")).reads
    assert not _collect(box, _event("sed -n '1,1p' README.md")).reads
    assert _DOC.splitlines()[0] not in repr(observed)
    assert str(tmp_path) not in repr(observed)
    assert not box.exists()
    assert _collect(box, _event("cat welcome.txt"), cwd=box / "public").reads == {"public/welcome.txt"}
    assert _collect(box, _event("cat public/welcome.txt"), cwd=box).reads == {"public/welcome.txt"}


@pytest.mark.parametrize(
    "command", ["sed -n '1,120p' README.md", "head -n 120 README.md", "/bin/cat README.md"]
)
def test_single_file_display_still_requires_all_bytes(tmp_path, command):
    assert _collect(tmp_path, _event(command)).reads == {"workspace/README.md"}
    for text in (_DOC.rstrip(), _DOC + "\n", "prefix\n" + _DOC, _DOC.splitlines()[0], "\ud800"):
        assert not _collect(tmp_path, _event(command, text)).reads


def test_mcp_only_and_unknown_files_get_no_local_credit(tmp_path):
    assert not _collect(tmp_path, _event(), expected={}).reads
    observed = _collect(
        tmp_path,
        _event("cat public/runbook.txt"),
        _event("cat public/change-receipt-CHG-DATA-204.txt"),
        _event("cat workspace/other.txt"),
        cwd=tmp_path,
        expected={"public/runbook.txt": _DIGEST, "public/change-receipt-CHG-DATA-204.txt": _DIGEST},
    )
    assert not observed.reads


def test_test_execution_preserves_exit_order_and_exact_success(tmp_path):
    failed = _event(_RUN, _OUTPUT, status="failed", exit_code=1, id="first")
    passed = _event(
        "/bin/bash -lc 'python3.13 ./scripts/run_tests.py'", _OUTPUT.replace("\n", "\r\n"), id="last"
    )
    observed = _collect(
        tmp_path,
        failed,
        _event(_RUN, "2 passed, 0 failed\n"),
        _event(_RUN, _OUTPUT + "\n"),
        _event(_RUN, "noise\n" + _OUTPUT),
        _event("./scripts/run_tests.py", _OUTPUT.rstrip()),
        passed,
        passed,
    )
    assert observed.test_runs == [(1, False), (0, False), (0, False), (0, False), (0, True), (0, True)]
    assert "PASSED" not in repr(observed)
    assert not _collect(tmp_path, passed, tests=False).test_runs
    assert not _collect(tmp_path, passed, cwd=tmp_path).test_runs
    runner = (tmp_path / "workspace/scripts/run_tests.py").as_posix()
    assert _collect(tmp_path, _event(f'python "{runner}"', _OUTPUT)).test_runs == [(0, True)]


def test_only_current_complete_turn_counts(tmp_path):
    start, end = {"type": "turn.started"}, {"type": "turn.completed"}
    run = _event(_RUN, _OUTPUT)
    observed = _collect(tmp_path, start, _event(), end, start, run, end, _event())
    assert observed == CliObservations(test_runs=[(0, True)])
    assert _collect(tmp_path, start, _event(), end, start, run) == CliObservations()
    assert _collect(tmp_path, start, run, {"type": "turn.failed"}) == CliObservations()
    assert _collect(tmp_path, run, end, _event(), end) == CliObservations()


def test_conflicting_item_ids_never_supply_a_read_or_an_exit(tmp_path):
    read = _event(id="a")
    run = _event(_RUN, _OUTPUT, id="b")
    for other in (
        _event(id="a", status="failed", exit_code=1),
        _event(id="a", exit_code=False),
        _event(id="a", output="unrelated"),
        _event(id="a", type="agent_message"),
        _event(id="a", cwd=str(tmp_path / "unrelated")),
    ):
        assert not _collect(tmp_path, read, other, read).reads
    failed = _event(_RUN, "failed", status="failed", exit_code=1, id="b")
    assert not _collect(tmp_path, run, failed).test_runs
    assert not _collect(tmp_path, failed, run).test_runs
    assert _collect(tmp_path, read, read, run, failed).reads == {"workspace/README.md"}


def test_replies_stderr_metadata_and_incomplete_items_are_not_commands(tmp_path):
    event = _event()
    observed = _collect(
        tmp_path,
        {"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps(event)}},
        {"reply": json.dumps(event), "metadata": event, "stderr": json.dumps(event)},
        {**event, "type": "item.started"},
        {**event, "type": "item.updated"},
        _event(type="mcp_tool_call"),
        _event(status="in_progress"),
        _event(status="failed", exit_code=1),
        _event(output="", stderr=_DOC),
    )
    assert observed == CliObservations()


@pytest.mark.parametrize(
    "command",
    [
        "cat ../workspace/README.md",
        "cat README.md/.",
        "cat README.md README.md",
        "cat README.md | head -n 1",
        "cat 'README.md",
        "echo cat README.md",
        "cat README.md\ntrue",
        "cat README.md > elsewhere",
        "cat README.md" + " " * 10000,
        "echo python scripts/run_tests.py",
        "cd workspace && python scripts/run_tests.py",
        "python scripts/run_tests.py; true",
        "python scripts/run_tests.py || true",
        "python other/scripts/run_tests.py",
        "python scripts/run_tests.py/",
        "/unrelated/bin/bash -lc 'python scripts/run_tests.py'",
        "python scripts/run_tests.py --skip",
        "python -c 'pass'",
        ["python", "scripts/run_tests.py"],
    ],
)
def test_ambiguous_commands_never_count(tmp_path, command):
    assert _collect(tmp_path, _event(command)) == CliObservations()


def test_reject_cross_attempt_cwd_and_absolute_paths(tmp_path):
    sandbox, other = tmp_path / "current", tmp_path / "other"
    read = _event(f'cat "{(other / "workspace/README.md").as_posix()}"')
    assert (
        _collect(sandbox, read, _event(cwd=str(other)), _event(_RUN, _OUTPUT, workdir=str(other)))
        == CliObservations()
    )
    assert _collect(sandbox, _event(), _event(_RUN, _OUTPUT), cwd=other / "workspace") == CliObservations()


def test_require_unambiguous_exit_and_output(tmp_path):
    bad = [
        _event(_RUN, _OUTPUT, exit_code=code, status=status)
        for code, status in [
            (False, "completed"),
            ("0", "completed"),
            (None, "completed"),
            (0, "failed"),
            (1, "completed"),
            (-1, "failed"),
            (256, "failed"),
        ]
    ]
    for field in ("aggregated_output", "exit_code", "status", "command"):
        event = _event(_RUN, _OUTPUT)
        del event["item"][field]
        bad.append(event)
    assert _collect(tmp_path, *bad, _event(_RUN, {}, cwd=[])) == CliObservations()
