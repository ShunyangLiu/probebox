"""Minimal cross-platform advisory file locking (POSIX flock / Windows msvcrt)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Any

if os.name == "nt":
    import msvcrt  # type: ignore[import-not-found]
else:
    import fcntl


def acquire_file_lock(fh: IO[Any], *, non_blocking: bool = False) -> None:
    """Acquire an exclusive advisory lock on an open file handle."""
    if os.name == "nt":
        fh.seek(0)
        mode = msvcrt.LK_NBLCK if non_blocking else msvcrt.LK_LOCK  # type: ignore[attr-defined]
        try:
            msvcrt.locking(fh.fileno(), mode, 1)  # type: ignore[attr-defined]
        except OSError as exc:
            if non_blocking:
                raise BlockingIOError(str(exc)) from exc
            raise
        return

    flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if non_blocking else 0)
    fcntl.flock(fh.fileno(), flags)


def release_file_lock(fh: IO[Any]) -> None:
    """Release an advisory lock held on an open file handle."""
    if os.name == "nt":
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
        return

    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@contextmanager
def file_lock(lock_path: Path) -> Iterator[None]:
    """Context manager acquiring an exclusive advisory lock on `lock_path`."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as fh:
        acquire_file_lock(fh)
        try:
            yield
        finally:
            release_file_lock(fh)
