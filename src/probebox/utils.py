"""Shared low-level utilities (URL origins, process-group cleanup, bounded log reading)."""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import subprocess
import time
from typing import IO, Any
from urllib.parse import urlparse

OriginTuple = tuple[str, str, int]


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
    pgid: int | None,
    *,
    term_timeout: float = 2.0,
    kill_timeout: float = 2.0,
) -> None:
    """Terminate and reap a subprocess plus all descendants in its POSIX process group."""
    if os.name != "nt" and pgid is not None:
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

    if proc is not None and _is_proc_running(proc):
        proc.terminate()
        await _wait_proc_once(proc, term_timeout)
        if _is_proc_running(proc):
            proc.kill()
            await _wait_proc_once(proc, kill_timeout)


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
