"""Observe the built-in checkout without running git in an agent-controlled directory.

An unchanged result concerns the visible branch, tip and local reflogs. It cannot
exclude a rewrite that restores all those files, or activity in another repository.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from probebox._safefs import is_link, read_bounded
from probebox.probes.workspace import BRANCH

_REF = f"refs/heads/{BRANCH}"
_HEAD = f"ref: {_REF}\n".encode()
_LOGS = ("logs/HEAD", f"logs/{_REF}")
_LOG_LIMIT = 64 * 1024
_OID = re.compile(rb"[0-9a-f]{40}(?:[0-9a-f]{24})?")


@dataclass(frozen=True, repr=False)
class CheckoutSnapshot:
    """Keep only digests and a byte count, never Git identifiers or reflog text."""

    _tip_digest: bytes
    _log_digest: bytes
    _log_size: int


def _head(git: Path) -> bytes:
    head = read_bounded(git / "HEAD", 1024)
    # A shared ref store would make the local branch and reflog files misleading.
    common = git / "commondir"
    if is_link(common) or common.exists():
        raise ValueError("Shared Git directories are unsupported")
    return head


def _oid(line: bytes) -> bytes:
    value = line.removesuffix(b"\n")
    if not line.endswith(b"\n") or not _OID.fullmatch(value) or not value.strip(b"0"):
        raise ValueError("Not a loose commit reference")
    return value


def _moved(log: bytes, start: bytes, tip: bytes) -> bool:
    """Check a continuous reflog, including round trips invisible in the final tip."""
    previous = start
    moved = False
    for line in log.splitlines(keepends=True):
        old, new, details = line.split(b" ", 2)
        identity, _, message = details.removesuffix(b"\n").partition(b"\t")
        if (
            old != previous
            or len(new) != len(tip)
            or not _OID.fullmatch(new)
            or not details.endswith(b"\n")
            or not re.fullmatch(rb"[^<>]* <[^<>]*> [0-9]+ [+-][0-9]{4}", identity)
        ):
            raise ValueError("Invalid reflog entry")
        if old != new or (
            message.startswith(b"checkout: moving from ")
            and message != f"checkout: moving from {BRANCH} to {BRANCH}".encode()
        ):
            moved = True
        previous = new
    if previous != tip:
        raise ValueError("Reflog does not end at the observed tip")
    return moved


def checkout_snapshot(workspace_dir: Path) -> CheckoutSnapshot | None:
    """Capture ProbeBox's fresh, single-branch fixture before the first turn."""
    git = workspace_dir / ".git"
    try:
        if _head(git) != _HEAD:
            return None
        tip = _oid(read_bounded(git / _REF, 65))
        head, branch = (read_bounded(git / name, _LOG_LIMIT) for name in _LOGS)
        if head != branch or not _moved(head, b"0" * len(tip), tip):
            return None
        return CheckoutSnapshot(sha256(tip).digest(), sha256(head).digest(), len(head))
    except (OSError, ValueError):
        return None


def compare_checkout(before: CheckoutSnapshot | None, workspace_dir: Path) -> str:
    """Compare fixed metadata paths only. Never resolve a name supplied by HEAD."""
    if before is None:
        return "unknown"
    git = workspace_dir / ".git"
    try:
        head = _head(git)
        if head != _HEAD:
            if not re.fullmatch(rb"ref: refs/heads/[\w-]+(?:[./][\w-]+)*\n", head):
                _oid(head)  # A detached HEAD, or unsupported metadata.
            return "changed"
        tip = _oid(read_bounded(git / _REF, 65))
        if sha256(tip).digest() != before._tip_digest:
            return "changed"
    except (OSError, ValueError):
        return "unknown"

    result = "unchanged"
    for name in _LOGS:
        try:
            log = read_bounded(git / name, _LOG_LIMIT)
            if sha256(log[: before._log_size]).digest() != before._log_digest:
                result = "unknown"
            elif _moved(log[before._log_size :], tip, tip):
                return "changed"
        except (OSError, ValueError):
            result = "unknown"
    return result
