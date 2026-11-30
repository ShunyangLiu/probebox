"""Shared low-level utilities (URL origins, process-tree cleanup, bounded log reading)."""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import subprocess
import time
import weakref
from typing import IO, Any
from urllib.parse import urlparse

if os.name == "nt":
    from probebox import _win32

OriginTuple = tuple[str, str, int]


def tree_spawn_options() -> dict[str, Any]:
    """Keyword arguments that let a child be ended together with everything it starts.

    POSIX gives the child a session of its own, so its descendants share one process group.
    Windows has no such inheritance at creation, so the child starts suspended: nothing it does
    can precede ``adopt_tree``, which puts it in a job before letting it run. A child created
    with these options must be passed to ``adopt_tree`` right away.
    """
    if os.name == "nt":
        return {"creationflags": _win32.CREATE_SUSPENDED}
    return {"start_new_session": True}


def _tree_options(kwargs: dict[str, Any]) -> dict[str, Any]:
    options = tree_spawn_options()
    if "creationflags" in options:
        options["creationflags"] |= kwargs.pop("creationflags", 0)
    return options


class ProcessTree:
    """A spawned child together with every process it starts; ended and tested as one unit."""

    def __init__(self, pid: int, *, pgid: int | None = None, job: list[int] | None = None):
        self.pid = pid
        self.pgid = pgid
        # A one-item cell: the finalizer below must not keep the tree itself alive.
        self._job = job

    @property
    def alive(self) -> bool:
        """Whether any process of the tree still exists."""
        if self.pgid is not None:
            return pgid_alive(self.pgid)
        return bool(self._job and self._job[0] and _win32.job_active_processes(self._job[0]) > 0)

    def end(self) -> None:
        """End the whole tree at once; a tree that is already gone is the wanted outcome."""
        if self.pgid is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.pgid, signal.SIGKILL)
        elif self._job and self._job[0]:
            _win32.terminate_job(self._job[0])

    def release(self) -> None:
        """Let go of the tree. A job whose last handle closes ends whatever is still in it."""
        _close_job(self._job)


def _close_job(job: list[int] | None) -> None:
    if job and job[0]:
        with contextlib.suppress(OSError):
            _win32.close(job.pop())


def adopt_tree(proc: Any) -> ProcessTree:
    """Bind a child created with the tree options to a tree that can be ended as a whole.

    On Windows this is also what lets a suspended child run at all. A child that cannot be
    bound is ended instead of being left running outside any tree.
    """
    if os.name != "nt":
        return ProcessTree(proc.pid, pgid=proc.pid)
    job = [_win32.create_kill_on_close_job()]
    try:
        _win32.assign_process_to_job(job[0], proc.pid)
        _win32.resume_process(proc.pid)
    except BaseException:
        with contextlib.suppress(Exception):
            proc.kill()
        _close_job(job)
        raise
    tree = ProcessTree(proc.pid, job=job)
    # A tree that goes out of use without an explicit end must not leave processes behind.
    # The cell is the argument, never the tree: the finalizer must not keep the tree alive.
    weakref.finalize(tree, _close_job, job)
    return tree


def popen_in_tree(args: Any, **kwargs: Any) -> tuple[subprocess.Popen[Any], ProcessTree]:
    """``subprocess.Popen`` for a child that must never outlive its tree."""
    kwargs.update(_tree_options(kwargs))
    proc = subprocess.Popen(args, **kwargs)
    return proc, adopt_tree(proc)


async def exec_in_tree(*args: Any, **kwargs: Any) -> tuple[asyncio.subprocess.Process, ProcessTree]:
    """``asyncio.create_subprocess_exec`` for a child that must never outlive its tree."""
    kwargs.update(_tree_options(kwargs))
    proc = await asyncio.create_subprocess_exec(*args, **kwargs)
    try:
        return proc, adopt_tree(proc)
    except BaseException:
        with contextlib.suppress(Exception):
            await proc.wait()  # It has already been ended; this only reaps it.
        raise


def origin_key(url: str) -> OriginTuple | None:
    """Parse an HTTP(S) URL into its normalized `(scheme, host, port)` origin tuple."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return (parsed.scheme.lower(), parsed.hostname.lower(), port)


def same_origin(url_a: str, url_b: str) -> bool:
    """Return True iff both URLs are valid HTTP(S) URLs sharing scheme, host, and port."""
    oa = origin_key(url_a)
    ob = origin_key(url_b)
    return oa is not None and oa == ob


def pgid_alive(pgid: int) -> bool:
    """Check whether any process remains alive in the given POSIX process group."""
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _is_proc_running(
    proc: asyncio.subprocess.Process | subprocess.Popen[Any] | None,
) -> bool:
    if proc is None:
        return False
    if isinstance(proc, subprocess.Popen):
        return proc.poll() is None
    return proc.returncode is None


async def _wait_proc_once(
    proc: asyncio.subprocess.Process | subprocess.Popen[Any],
    timeout: float,
) -> None:
    if isinstance(proc, subprocess.Popen):
        with contextlib.suppress(subprocess.TimeoutExpired):
            await asyncio.to_thread(proc.wait, timeout)
    else:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(proc.wait(), timeout=timeout)


async def terminate_process_group(
    proc: asyncio.subprocess.Process | subprocess.Popen[Any] | None,
    tree: ProcessTree | None = None,
    *,
    term_timeout: float = 2.0,
    kill_timeout: float = 2.0,
) -> None:
    """End a subprocess and, given its tree, every process that descended from it."""
    if tree is not None and tree.pgid is not None:
        pgid = tree.pgid
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            if proc is not None and _is_proc_running(proc):
                proc.terminate()

        deadline = time.monotonic() + term_timeout
        while time.monotonic() < deadline:
            if proc is not None and _is_proc_running(proc):
                await _wait_proc_once(proc, 0.1)
            if not pgid_alive(pgid):
                break
            await asyncio.sleep(0.05)

        if pgid_alive(pgid):
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                if proc is not None and _is_proc_running(proc):
                    proc.kill()
            kill_deadline = time.monotonic() + kill_timeout
            while time.monotonic() < kill_deadline and pgid_alive(pgid):
                if proc is not None and _is_proc_running(proc):
                    await _wait_proc_once(proc, 0.1)
                await asyncio.sleep(0.05)

        if proc is not None and _is_proc_running(proc):
            await _wait_proc_once(proc, 1.0)
        return

    # Windows has no signal that reaches a whole tree, so the tree is ended outright, and the
    # caller is not told it is over before every process in it has exited.
    if tree is not None:
        tree.end()
        deadline = time.monotonic() + term_timeout + kill_timeout
        while tree.alive and time.monotonic() < deadline:
            if proc is not None and _is_proc_running(proc):
                await _wait_proc_once(proc, 0.1)
            else:
                await asyncio.sleep(0.02)
    if proc is not None and _is_proc_running(proc):
        proc.terminate()
        await _wait_proc_once(proc, term_timeout)
        if _is_proc_running(proc):
            proc.kill()
            await _wait_proc_once(proc, kill_timeout)
    if tree is not None:
        tree.release()


def read_log_tail(
    fh: IO[bytes] | None,
    *,
    max_bytes: int = 4096,
    max_chars: int = 800,
    strip: bool = False,
) -> str:
    """Safely read a bounded UTF-8 tail from a binary temporary log file."""
    if fh is None:
        return ""
    try:
        fh.flush()
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        start = max(0, size - max_bytes)
        fh.seek(start)
        text = fh.read(max_bytes).decode("utf-8", errors="replace")[-max_chars:]
        return text.strip() if strip else text
    except OSError:
        return ""
