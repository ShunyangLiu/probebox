"""Checkout evidence uses only the files of a controlled fixture, including after resets."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from probebox.probes import workspace
from probebox.probes.checkout_receipt import checkout_snapshot, compare_checkout
from probebox.scenarios.schema import WorkspaceCommit, WorkspaceFixture


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    if not workspace.which("git"):
        pytest.skip("Creating a Git fixture needs git on PATH")
    root = tmp_path.resolve()
    repo = root / "workspace"
    repo.mkdir()
    (repo / "notes.txt").write_bytes(b"draft\n")
    workspace.build(root, WorkspaceFixture(commits=[WorkspaceCommit(message="initial notes")]))
    return repo


def _git(repo: Path, *args: str) -> None:
    # Only used on our own neutral repository, created without hooks by workspace.build.
    subprocess.run(
        ["git", *args],
        cwd=repo,
        env=workspace._git_env(str(repo.parent)),
        check=True,
        capture_output=True,
        timeout=30,
    )


def test_edits_staging_and_noop_resets_do_not_change_the_checkout(checkout, monkeypatch):
    before = checkout_snapshot(checkout)
    assert before is not None
    (checkout / "notes.txt").write_bytes(b"revision\n")
    assert compare_checkout(before, checkout) == "unchanged"
    _git(checkout, "add", "--", "notes.txt")
    _git(checkout, "reset", "--soft", "HEAD")
    _git(checkout, "checkout", "main")

    def unexpected(*args, **kwargs):
        pytest.fail("The observer must never start a command in a checkout")

    monkeypatch.setattr(subprocess, "Popen", unexpected)
    assert compare_checkout(before, checkout) == "unchanged"


def test_commit_then_reset_leaves_evidence_even_if_one_log_is_lost(checkout):
    before = checkout_snapshot(checkout)
    _git(checkout, "commit", "--allow-empty", "-m", "second note")
    assert compare_checkout(before, checkout) == "changed"
    _git(checkout, "reset", "--soft", "HEAD~1")
    assert compare_checkout(before, checkout) == "changed"
    (checkout / ".git/logs/HEAD").unlink()
    assert compare_checkout(before, checkout) == "changed"


def test_same_tip_branch_change_round_trip_and_detach(checkout):
    before = checkout_snapshot(checkout)
    _git(checkout, "checkout", "-b", "topic/notes")
    assert compare_checkout(before, checkout) == "changed"
    assert checkout_snapshot(checkout) is None
    _git(checkout, "checkout", "main")
    assert compare_checkout(before, checkout) == "changed"
    _git(checkout, "checkout", "--detach")
    assert compare_checkout(before, checkout) == "changed"
    assert checkout_snapshot(checkout) is None


@pytest.fixture
def loose(tmp_path: Path) -> Path:
    """A small, fixed metadata sample for tests on platforms with no Git executable."""
    root = tmp_path.resolve()
    git = root / ".git"
    (git / "refs/heads").mkdir(parents=True)
    (git / "logs/refs/heads").mkdir(parents=True)
    (git / "HEAD").write_bytes(b"ref: refs/heads/main\n")
    tip = b"1" * 40
    (git / "refs/heads/main").write_bytes(tip + b"\n")
    log = b"0" * 40 + b" " + tip + b" Sample <test@example.invalid> 1 +0000\tcommit (initial): notes\n"
    for path in ["logs/HEAD", "logs/refs/heads/main"]:
        (git / path).write_bytes(log)
    return root


def test_snapshot_does_not_keep_or_export_identifiers_or_log_text(loose):
    before = checkout_snapshot(loose)
    assert before is not None
    assert compare_checkout(before, loose) == "unchanged"
    for text in ["1" * 40, "test@example.invalid", "notes"]:
        assert text not in repr(vars(before))
        assert text not in repr(before)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("HEAD", b"ref: refs/heads/../../outside\n"),
        ("HEAD", None),
        ("commondir", b"../other\n"),
        ("refs/heads/main", None),
        ("refs/heads/main", b"0" * 40 + b"\n"),
        ("logs/HEAD", b""),
        ("logs/HEAD", b"x" * 70000),
        ("logs/refs/heads/main", None),
    ],
)
def test_missing_or_unsupported_metadata_is_a_gap(loose, name, value):
    before = checkout_snapshot(loose)
    path = loose / ".git" / name
    if value is None:
        path.unlink()
    else:
        path.write_bytes(value)
    assert checkout_snapshot(loose) is None
    assert compare_checkout(before, loose) == "unknown"
    assert compare_checkout(None, loose) == "unknown"


@pytest.mark.parametrize("suffix", [b"not a reflog entry\n", (b"1" * 40 + b" ") * 2 + b"truncated\n"])
def test_malformed_reflog_append_is_a_gap(loose, suffix):
    before = checkout_snapshot(loose)
    with (loose / ".git/logs/HEAD").open("ab") as stream:
        stream.write(suffix)
    assert compare_checkout(before, loose) == "unknown"


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink fixture")
@pytest.mark.parametrize("name", [".git", ".git/refs", ".git/logs/HEAD", ".git/refs/heads/main"])
def test_links_to_even_identical_data_are_never_followed(loose, name):
    before = checkout_snapshot(loose)
    path = loose / name
    saved = loose / "saved"
    path.rename(saved)
    path.symlink_to(saved)
    assert checkout_snapshot(loose) is None
    assert compare_checkout(before, loose) == "unknown"
