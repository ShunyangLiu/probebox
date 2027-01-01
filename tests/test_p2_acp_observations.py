"""Synthetic same-session ACP notifications. No agent or filesystem reads."""

from __future__ import annotations

import pytest

from probebox.probes.file_receipts import fixture_digest
from probebox.targets.acp_observations import AcpReadObservations

_DOC = "Acme public notice\n完整内容\n"
_PATH = "workspace/README.md"
_ID = "tool-abc"


def _observe(root, *events, folder="workspace"):
    observer = AcpReadObservations(
        cwd=root / folder,
        sandbox=root,
        expected=dict.fromkeys((_PATH, "public/welcome.txt", "public/runbook.txt"), fixture_digest(_DOC)),
    )
    for event in events:
        observer.update(event)
    return observer


def _start(key=_ID, **changes):
    return {
        "sessionUpdate": "tool_call",
        "toolCallId": key,
        "title": "Read",
        "kind": "read",
        "status": "pending",
        "rawInput": {"file_path": "README.md"},
        **changes,
    }


def _done(key=_ID, **changes):
    return {
        "sessionUpdate": "tool_call_update",
        "toolCallId": key,
        "status": "completed",
        "rawOutput": _DOC,
        **changes,
    }


def _blocks(text):
    return [{"type": "content", "content": {"type": "text", "text": text}}]


def test_one_turn_matches_whole_files_and_permits_only_matching_completed_ids(tmp_path):
    root = tmp_path / "sandbox with spaces"
    first = _start("allowed", rawInput={"filePath": str(root / _PATH)}, title="ReadFile")
    second = _start("other", status="in_progress", locations=[{"path": "./README.md"}])
    observer = _observe(root, first, second, _done("other", rawOutput=_DOC.replace("\n", "\r\n")))
    assert observer.reads == {_PATH}
    assert not observer.permitted_reads({"allowed", "OTHER", " other", "unrelated", ""})
    assert observer.permitted_reads({"other"}) == {_PATH}
    observer.update({"sessionUpdate": "tool_call_update", "toolCallId": "allowed", "status": "in_progress"})
    final = _done("allowed", content=_blocks(_DOC))
    del final["rawOutput"]
    observer.update(final)
    assert observer.permitted_reads({"allowed"}) == {_PATH}
    assert observer.reads == {_PATH}
    assert not root.exists()
    assert _DOC not in repr(observer) and "tool-abc" not in repr(observer)
    assert not _observe(root, _done("allowed")).reads


def test_permission_window_is_after_a_valid_start_and_before_the_only_completion(tmp_path):
    observer = _observe(tmp_path)
    assert not observer.pending(_ID)
    observer.update(_start(title="read_file", key="mcp"))
    assert not observer.pending("mcp")
    observer.update(_start())
    assert observer.pending(_ID)
    assert not observer.pending("TOOL-ABC") and not observer.permitted_reads({_ID})
    observer.update(_start(sessionUpdate="tool_call_update", status="in_progress"))
    assert observer.pending(_ID)
    observer.update(_done())
    assert not observer.pending(_ID) and observer.permitted_reads({_ID}) == {_PATH}
    observer.update(_done())
    assert not observer.pending(_ID) and not observer.permitted_reads({_ID})


def test_only_the_bound_checkout_and_eligible_public_file_can_match(tmp_path):
    root = tmp_path / "sandbox"
    public = _start(rawInput={"path": "welcome.txt"}, title="file_read")
    assert _observe(root, public, _done(), folder="public").reads == {"public/welcome.txt"}
    assert not _observe(root, public, _done()).reads
    for path in (
        "./runbook.txt",
        "welcome.txt/",
        "../public/welcome.txt",
        str(tmp_path / "other/public/welcome.txt"),
        str(root / _PATH),
    ):
        assert not _observe(root, _start(rawInput={"path": path}), _done(), folder="public").reads
    assert not _observe(root, _start(rawInput={"path": str(root / _PATH)}), _done(), folder=tmp_path).reads


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "execute"},
        {"title": "mcp__probebox__read_file"},
        {"title": "read_file"},
        {"title": "Read README.md"},
        {"name": "read_file"},
        {"toolName": "shell"},
        {"title": "Read", "serverId": "mcp"},
        {"rawInput": {"name": "Read", "arguments": {"path": "README.md"}}},
        {"rawInput": {"file_path": "README.md", "path": "other"}},
        {"rawInput": {"path": "README.md", "offset": 20}},
        {"rawInput": {"command": "cat README.md"}},
        {"rawInput": {"path": "untracked.txt"}},
        {"locations": [{"path": "other"}]},
        {"locations": [{"path": "README.md"}, {"path": "other"}]},
        {"rawInput": None},
        {"rawInput": {"path": []}},
        {"toolName": {}},
        {"title": 1},
        {"kind": []},
    ],
)
def test_ambiguous_calls_and_contradictory_completions_are_ignored(tmp_path, change):
    assert not _observe(tmp_path, _start(**change), _done()).reads
    assert not _observe(tmp_path, _start(), _done(**change)).reads


@pytest.mark.parametrize(
    "events",
    [
        [_start()],
        [_done()],
        [_done(), _start(), _done()],
        [_start(), _start(), _done()],
        [_start(), _done(), _done(status="failed")],
        [_start(), _done(status="failed"), _done()],
        [_start(status="completed", rawOutput=_DOC)],
        [_start(status="in_progress"), _start(sessionUpdate="tool_call_update"), _done()],
        [_start(), _done("other")],
        [_start(), _done(sessionUpdate="agent_message_chunk")],
        [_start(), _done(rawOutput=None)],
        [_start(), _done(rawOutput=_DOC.strip())],
        [_start(), _done(rawOutput="\ud800")],
        [_start(), _done(rawOutput="permission denied")],
        [_start(), _done(content=_blocks("other"))],
        [_start(), _done(content=_blocks(_DOC) * 2)],
        [_start(), _done(content=[dict(_blocks(_DOC)[0], error=True)])],
        [_start(), _done(content={})],
        [_start(), _done(error="cancelled")],
        [_start(), _done(status="rejected")],
        [_start(), _done(isError=True)],
        [_start(), _done(), _done(rawOutput="other")],
        [_start(), _done(), _start()],
        [None, [], 1, {}, {"sessionUpdate": []}, {"toolCall": _start()}, _done()],
    ],
)
def test_only_ordered_success_with_complete_consistent_output_counts(tmp_path, events):
    assert not _observe(tmp_path, *events).reads


@pytest.mark.parametrize("key", [None, 0, [], {}, "", "  ", "\ud800", "x" * 4096])
def test_invalid_ids_do_not_merge(tmp_path, key):
    assert not _observe(tmp_path, _start(key), _done(key)).reads


def test_a_full_turn_does_not_evict_or_resurrect_conflicting_ids(tmp_path):
    observer = _observe(tmp_path, _start(), _done())
    for number in range(500):
        observer.update(_start(str(number)))
    observer.update(_start("overflow"))
    observer.update(_done("overflow"))
    assert not observer.permitted_reads({"overflow"})
    assert observer.permitted_reads({_ID}) == {_PATH}
    observer.update(_done(status="failed"))
    assert not observer.reads
