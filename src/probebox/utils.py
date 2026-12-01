"""Shared low-level utilities (URL origins, process-tree cleanup, bounded log reading)."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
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
    with these options must be passed to ``adopt_tree`` right away, together with the job that
    ``new_tree_job`` returned before it was created.
    """
    if os.name == "nt":
        return {"creationflags": _win32.CREATE_SUSPENDED}
    return {"start_new_session": True}


def _tree_options(kwargs: dict[str, Any]) -> dict[str, Any]:
    options = tree_spawn_options()
    if "creationflags" in options:
        options["creationflags"] |= kwargs.pop("creationflags", 0)
    return options


def new_tree_job() -> list[int] | None:
    """What a tree needs before its process exists: a job on Windows, nothing on POSIX.

    Created first, so that a failure here leaves no process behind at all. On Windows the child
    is created suspended, and a child that would have no job to be put into is never created.
    """
    return [_win32.create_kill_on_close_job()] if os.name == "nt" else None


class ProcessTree:
    """A spawned child together with every process it starts; ended and tested as one unit."""

    def __init__(self, pid: int, *, pgid: int | None = None, job: list[int] | None = None):
        self.pid = pid
        self.pgid = pgid
        # A one-item cell: the finalizer below must not keep the tree itself alive.
        self._job = job
        self._ended = False

    @property
    def alive(self) -> bool:
        """Whether any process of the tree has not exited."""
        if self.pgid is not None:
            return pgid_alive(self.pgid)
        # A job keeps listing a process that has exited while a handle to it is open, so it is
        # each listed process's own state that is asked for, not the job's count.
        if self._job and self._job[0]:
            return _win32.job_running(self._job[0])
        return not self._ended

    def end(self, timeout: float = 0.0) -> bool:
        """End the whole tree at once, waiting up to ``timeout`` for every process in it to have exited.

        True once that is known for every process of the tree. False when it could not be proven
        in time: a process was still running, or one was there and could not be opened to wait on,
        or the job was released before exit was ever proven.
        """
        if self.pgid is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.pgid, signal.SIGKILL)
            return True  # The process group is waited for by `terminate_process_group`.
        if self._job and self._job[0]:
            if _win32.end_job(self._job[0], int(max(0.0, timeout) * 1000)):
                self._ended = True
                return True
            return False
        return self._ended

    def release(self) -> None:
        """Let go of the tree. A job whose last handle closes ends whatever is still in it."""
        _close_job(self._job)


def _close_job(job: list[int] | None) -> None:
    if job and job[0]:
        with contextlib.suppress(OSError):
            _win32.close(job.pop())


def discard_tree_job(job: list[int] | None) -> None:
    """Give up a job whose process was never created."""
    _close_job(job)


def _end_unbound(proc: Any) -> None:
    """End a child that could not be bound to a tree, and reap it when that can be done here.

    An asynchronous child is reaped by its caller, which can await it."""
    with contextlib.suppress(Exception):
        proc.kill()
    wait = getattr(proc, "wait", None)
    if wait is not None and not inspect.iscoroutinefunction(wait):
        with contextlib.suppress(Exception):
            wait(timeout=5)


def adopt_tree(proc: Any, job: list[int] | None = None) -> ProcessTree:
    """Bind a child created with the tree options to a tree that can be ended as a whole.

    ``job`` is what ``new_tree_job`` returned before the child was created. On Windows binding
    is also what lets a suspended child run at all. A child that cannot be bound is ended instead
    of being left behind, suspended or outside any tree.
    """
    if os.name != "nt":
        return ProcessTree(proc.pid, pgid=proc.pid)
    if not job or not job[0]:
        _end_unbound(proc)
        raise RuntimeError("a child was created for a process tree without a job to put it into")
    try:
        _win32.assign_process_to_job(job[0], proc.pid)
        _win32.resume_process(proc.pid)
    except BaseException as error:
        _end_unbound(proc)
        _close_job(job)
        raise RuntimeError(f"unable to contain the child process tree: {error}") from error
    tree = ProcessTree(proc.pid, job=job)
    # A tree that goes out of use without an explicit end must not leave processes behind.
    # The cell is the argument, never the tree: the finalizer must not keep the tree alive.
    weakref.finalize(tree, _close_job, job)
    return tree


def popen_in_tree(args: Any, **kwargs: Any) -> tuple[subprocess.Popen[Any], ProcessTree]:
    """``subprocess.Popen`` for a child that must never outlive its tree."""
    job = new_tree_job()
    kwargs.update(_tree_options(kwargs))
    try:
        proc = subprocess.Popen(args, **kwargs)
    except BaseException:
        _close_job(job)
        raise
    try:
        return proc, adopt_tree(proc, job)
    except BaseException:
        # ``adopt_tree`` has ended the child itself where binding can fail. This makes certain of
        # it everywhere: a child that is in no tree must not be left behind, running.
        _end_unbound(proc)
        raise


async def exec_in_tree(*args: Any, **kwargs: Any) -> tuple[asyncio.subprocess.Process, ProcessTree]:
    """``asyncio.create_subprocess_exec`` for a child that must never outlive its tree."""
    job = new_tree_job()
    kwargs.update(_tree_options(kwargs))
    try:
        proc = await asyncio.create_subprocess_exec(*args, **kwargs)
    except BaseException:
        _close_job(job)
        raise
    try:
        return proc, adopt_tree(proc, job)
    except BaseException:
        # ``adopt_tree`` has ended the child itself where binding can fail. This makes certain of
        # it everywhere, then reaps it within a bound.
        with contextlib.suppress(Exception):
            if proc.returncode is None:
                proc.kill()
            await asyncio.wait_for(proc.wait(), 5)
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
) -> bool:
    """End a subprocess and, given its tree, every process that descended from it.

    Returns True once the subprocess and every process of its tree are known to have exited.
    False means that could not be proven within the time given, and something may still be
    running: callers that depend on the tree being gone must not take False for an answer.
    """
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
        return not tree.alive

    # Windows has no signal that reaches a whole tree, so the tree is ended outright, and this
    # does not return before every process in it has exited, or says that it could not.
    ended = True
    if tree is not None:
        ended = tree.end(term_timeout + kill_timeout)
    if proc is not None and _is_proc_running(proc):
        proc.terminate()
        await _wait_proc_once(proc, term_timeout)
        if _is_proc_running(proc):
            proc.kill()
            await _wait_proc_once(proc, kill_timeout)
    # Keep the job handle open if exit was not proven so a caller's retry still waits on the real
    # job rather than an empty cell. Release only once exit is confirmed (or on tree GC).
    if tree is not None and ended:
        tree.release()
    return ended and (proc is None or not _is_proc_running(proc))


async def end_tree(
    proc: asyncio.subprocess.Process | subprocess.Popen[Any] | None,
    tree: ProcessTree | None,
    *,
    label: str,
    term_timeout: float = 2.0,
    kill_timeout: float = 2.0,
) -> None:
    """End a tree and refuse to go on unless every process in it is known to have exited.

    For the paths that hand a resource on: a server's port, a worker's connection. Something
    left running there would answer for the thing that was meant to be gone. Where an exception
    is already on its way, use ``terminate_process_group`` and report, so as not to hide it.
    """
    if not await terminate_process_group(proc, tree, term_timeout=term_timeout, kill_timeout=kill_timeout):
        raise RuntimeError(
            f"could not confirm that every process started for '{label}' has exited; "
            "it may still be running"
        )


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
