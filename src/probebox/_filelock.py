"""Minimal cross-platform advisory file locking (POSIX flock / Windows msvcrt)."""

from __future__ import annotations

import errno
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from functools import partial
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
        deadline = time.monotonic() + 10
        while True:
            try:
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
                return
            except OSError as exc:
                if exc.errno != errno.EACCES:
                    raise
                if non_blocking:
                    raise BlockingIOError(str(exc)) from exc
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)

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
    with open(lock_path, "a+", encoding="utf-8", opener=partial(os.open, mode=0o600)) as fh:
        acquire_file_lock(fh)
        try:
            yield
        finally:
            release_file_lock(fh)
