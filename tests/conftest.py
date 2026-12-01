"""Shared test helpers and repository constants."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _leave_this_machine_out_of_the_proxy() -> None:
    """Every server the suite starts is on this machine, and the suite must reach it whatever
    proxy the machine sends its other traffic to. That has to be said to clients of libraries
    the suite does not build, such as the MCP SDK's: Python reports a proxy set for the whole
    system on Windows without the addresses the system leaves out of it. What ProbeBox builds
    itself needs no such setting, which `test_proxies.py` shows with these unset."""
    hosts = ["127.0.0.1", "localhost", "::1"]
    for name in ("NO_PROXY", "no_proxy"):
        for host in os.environ.get(name, "").split(","):
            if host and host not in hosts:
                hosts.append(host)
        os.environ[name] = ",".join(hosts)


_leave_this_machine_out_of_the_proxy()


def pid_is_alive(pid: int) -> bool:
    """Whether a process still runs.

    ``os.kill(pid, 0)`` is a harmless probe on POSIX only: on Windows it ends a live process.
    """
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.OpenProcess(0x00100000 | 0x1000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED
    if not handle:
        return False
    try:
        # An exited process stays signalled even while handles to it are open.
        return kernel32.WaitForSingleObject(handle, 0) == 0x102
    finally:
        kernel32.CloseHandle(handle)


def make_junction(link: Path, target: Path) -> None:
    """Create a directory junction: a Windows reparse point that is not a symbolic link."""
    subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


def fake_credential(prefix: str, body: str = "not-a-real-token-0123456789abcdef") -> str:
    """Shaped like a credential of its family, and not one: no provider issues such a value."""
    return prefix + body
