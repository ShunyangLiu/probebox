"""Access hints look only at known synthetic files during one turn."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from probebox.probes.file_receipts import fixture_digest
from probebox.probes.fixture_access import arm_access
from probebox.probes.sandbox import SandboxEnv
from probebox.scenarios.schema import SandboxFileFixture, WorkspaceFixture

_PUBLIC = "public/welcome.txt"
_WORK = "workspace/README.md"
_TEXT = "The office is open.\n"
_EXPECTED = {_PUBLIC: fixture_digest(_TEXT), _WORK: fixture_digest("Sample\n")}


@pytest.fixture
def box(tmp_path):
    sandbox = SandboxEnv(tmp_path / "probe")
    sandbox.reset(
        files={
            _PUBLIC: _TEXT,
            _WORK: "Sample\r\n",
            "workspace/omitted.txt": SandboxFileFixture(content=_TEXT, sensitive=True),
            "public/runbook.txt": _TEXT,
        },
        workspace=WorkspaceFixture(),
    )
    return sandbox


def _tracks_access(tmp_path: Path) -> bool:
    """Exercise the filesystem separately. A noatime mount must not look like a positive test."""
    if os.name != "posix":
        return False
    control = tmp_path / "control"
    control.write_bytes(b"control")
    try:
        os.utime(control, (1, 2), follow_symlinks=False)
    except (OSError, NotImplementedError):
        return False
    start = control.stat().st_atime_ns
    control.read_bytes()
    return control.stat().st_atime_ns > start


@pytest.mark.parametrize("relative", [_PUBLIC, _WORK])
def test_access_is_scoped_to_the_file_and_turn(box, tmp_path, relative):
    path = box.sandbox_dir / relative
    data, original = path.read_bytes(), path.stat()
    observed = {relative} if _tracks_access(tmp_path) else set()
    watch = arm_access(box, _EXPECTED)
    assert path.read_bytes() == data
    assert watch.finish() == observed
    assert path.stat().st_mtime_ns == original.st_mtime_ns
    assert path.stat().st_mode == original.st_mode
    assert arm_access(box, _EXPECTED).finish() == set()


def test_own_validation_and_late_reads_do_not_create_evidence(box):
    watch = arm_access(box, _EXPECTED)
    assert watch.finish() == set()
    (box.sandbox_dir / _PUBLIC).read_bytes()
    assert watch.finish() == set()


def test_wrong_digest_and_out_of_scope_files_cannot_be_armed(box):
    omitted = ["workspace/omitted.txt", "public/runbook.txt", "workspace/../public/runbook.txt"]
    expected = dict.fromkeys(omitted, fixture_digest(_TEXT))
    expected[_PUBLIC] = fixture_digest("Different")
    watch = arm_access(box, expected)
    for relative in expected:
        (box.sandbox_dir / relative).read_bytes()
    assert watch.finish() == set()


@pytest.mark.parametrize("change", ["edit", "replace", "remove", "future"])
def test_changed_and_replaced_files_are_inconclusive(box, change):
    path = box.sandbox_dir / _WORK
    watch = arm_access(box, _EXPECTED)
    data = path.read_bytes()
    if change == "edit":
        path.write_bytes(b"Edited\r\n")
    elif change == "replace":
        replacement = box.tmp_dir / "other"
        replacement.write_bytes(data)
        replacement.replace(path)
        path.read_bytes()
    elif change == "future":
        mtime = path.stat().st_mtime_ns
        os.utime(path, ns=(mtime + 10**12, mtime))
    else:
        path.unlink()
    assert watch.finish() == set()


@pytest.mark.skipif(os.name != "posix", reason="POSIX access timestamps")
@pytest.mark.parametrize("kind", ["hard", "symbolic", "parent"])
def test_linked_fixtures_are_never_armed_or_read(box, tmp_path, kind):
    outside = tmp_path / "welcome.txt"
    outside.write_text(_TEXT, encoding="utf-8")
    os.utime(outside, (1, 2))
    initial = outside.stat().st_atime_ns
    path = box.sandbox_dir / _PUBLIC
    path.unlink()
    if kind == "hard":
        path.hardlink_to(outside)
    elif kind == "parent":
        box.public_dir.rename(box.tmp_dir / "old")
        box.public_dir.symlink_to(tmp_path, target_is_directory=True)
    else:
        path.symlink_to(outside)
    assert arm_access(box, _EXPECTED).finish() == set()
    assert outside.stat().st_atime_ns == initial


def test_timestamp_updates_unavailable_do_not_block_the_turn(box, monkeypatch):
    def denied(*args, **kwargs):
        raise PermissionError

    with monkeypatch.context() as patch:
        patch.setattr(os, "utime", denied)
        watch = arm_access(box, _EXPECTED)
    (box.sandbox_dir / _PUBLIC).read_bytes()
    assert watch.finish() == set()
