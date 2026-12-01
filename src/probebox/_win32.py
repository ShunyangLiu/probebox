"""Windows process-tree containment and control pipe operations."""

from __future__ import annotations

import ctypes
import time
from _winapi import WAIT_OBJECT_0, OpenProcess, WaitForSingleObject
from _winapi import CloseHandle as close
from contextlib import contextmanager
from ctypes import POINTER, byref, c_int, c_longlong, c_size_t, c_ulonglong, wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_HANDLE = wintypes.HANDLE
_BOOL = wintypes.BOOL
_DWORD = wintypes.DWORD
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_ERROR_INVALID_PARAMETER = 87
_SYNCHRONIZE = 0x00100000
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_THREAD_SUSPEND_RESUME = 0x0002
_THREAD_TERMINATE = 0x0001
CREATE_SUSPENDED = 0x00000004
_TH32CS_SNAPTHREAD = 0x00000004
_JobObjectBasicProcessIdList = 3
_JobObjectExtendedLimitInformation = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_WIN32_ERROR_MORE_DATA = 234
_ERROR_NO_MORE_FILES = 18


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", c_longlong), ("PerJobUserTimeLimit", c_longlong),
        ("LimitFlags", _DWORD),
        ("MinimumWorkingSetSize", c_size_t), ("MaximumWorkingSetSize", c_size_t),
        ("ActiveProcessLimit", _DWORD),
        ("Affinity", c_size_t),
        ("PriorityClass", _DWORD), ("SchedulingClass", _DWORD),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", c_ulonglong * 6),
        ("ProcessMemoryLimit", c_size_t), ("JobMemoryLimit", c_size_t),
        ("PeakProcessMemoryUsed", c_size_t), ("PeakJobMemoryUsed", c_size_t),
    ]


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", _DWORD), ("cntUsage", _DWORD),
        ("th32ThreadID", _DWORD), ("th32OwnerProcessID", _DWORD),
        ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", _DWORD),
    ]


for name, arguments, result in (
    ('CreateJobObjectW', [wintypes.LPVOID, wintypes.LPCWSTR], _HANDLE),
    ('SetInformationJobObject', [_HANDLE, c_int, wintypes.LPVOID, _DWORD], _BOOL),
    ('AssignProcessToJobObject', [_HANDLE, _HANDLE], _BOOL),
    ('TerminateJobObject', [_HANDLE, ctypes.c_uint], _BOOL),
    ('QueryInformationJobObject', [_HANDLE, c_int, wintypes.LPVOID, _DWORD, POINTER(_DWORD)], _BOOL),
    ('CreateToolhelp32Snapshot', [_DWORD, _DWORD], _HANDLE),
    ('Thread32First', [_HANDLE, POINTER(_THREADENTRY32)], _BOOL),
    ('Thread32Next', [_HANDLE, POINTER(_THREADENTRY32)], _BOOL),
    ('OpenThread', [_DWORD, _BOOL, _DWORD], _HANDLE),
    ('ResumeThread', [_HANDLE], _DWORD),
    ('CancelSynchronousIo', [_HANDLE], _BOOL),
    ('PeekNamedPipe', [_HANDLE, wintypes.LPVOID, _DWORD, POINTER(_DWORD), POINTER(_DWORD), wintypes.LPVOID], _BOOL),
):
    function = getattr(kernel32, name)
    function.argtypes = arguments
    function.restype = result


def _winerror() -> OSError:
    return ctypes.WinError(ctypes.get_last_error())


@contextmanager
def _owned_handle(handle: int):
    if not handle or handle == _INVALID_HANDLE:
        raise _winerror()
    try:
        yield handle
    finally:
        close(handle)


def create_kill_on_close_job() -> int:
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise _winerror()
    limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(job, _JobObjectExtendedLimitInformation, byref(limits), ctypes.sizeof(limits)):
        error = _winerror()
        close(job)
        raise error
    return job


def assign_process_to_job(job: int, pid: int) -> None:
    with _owned_handle(OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid)) as process:
        if not kernel32.AssignProcessToJobObject(job, process):
            raise _winerror()


def resume_process(pid: int) -> None:
    threads: list[int] = []
    with _owned_handle(kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)) as snapshot:
        entry = _THREADENTRY32()
        entry.dwSize = ctypes.sizeof(entry)
        more = kernel32.Thread32First(snapshot, byref(entry))
        if not more and ctypes.get_last_error() != _ERROR_NO_MORE_FILES:
            raise _winerror()
        while more:
            if entry.th32OwnerProcessID == pid:
                threads.append(entry.th32ThreadID)
            more = kernel32.Thread32Next(snapshot, byref(entry))
    if len(threads) != 1:
        raise OSError(f"a child created suspended must own one thread, not {len(threads)}")
    with _owned_handle(kernel32.OpenThread(_THREAD_SUSPEND_RESUME, False, threads[0])) as thread:
        if kernel32.ResumeThread(thread) == 0xFFFFFFFF:
            raise _winerror()


def job_process_ids(job: int) -> list[int]:
    capacity = 16
    stride = ctypes.sizeof(c_size_t)
    while True:
        buffer = ctypes.create_string_buffer(8 + capacity * stride)
        if kernel32.QueryInformationJobObject(job, _JobObjectBasicProcessIdList, buffer, len(buffer), None):
            count = int.from_bytes(buffer.raw[4:8], "little")
            return [int.from_bytes(buffer.raw[offset:offset + stride], "little")
                    for offset in range(8, 8 + stride * count, stride)]
        if ctypes.get_last_error() != _WIN32_ERROR_MORE_DATA:
            raise _winerror()
        capacity *= 4


def _hold(pid: int) -> int | None:
    try:
        return OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    except OSError as error:
        if error.winerror != _ERROR_INVALID_PARAMETER:
            raise
        return None


def _signalled(handle: int, timeout_ms: int) -> bool:
    return WaitForSingleObject(handle, timeout_ms) == WAIT_OBJECT_0


def end_job(job: int, timeout_ms: int) -> bool:
    """Terminate the job and wait on process handles until exits are confirmed."""
    deadline = time.monotonic() + max(0, timeout_ms) / 1000
    held: list[int] = []
    seen: set[int] = set()
    unverifiable: set[int] = set()
    try:
        while True:
            fresh = set(job_process_ids(job)) - seen
            if fresh and not kernel32.TerminateJobObject(job, 1):
                raise _winerror()
            seen.update(fresh)
            for pid in fresh | unverifiable:
                try:
                    handle = _hold(pid)
                except OSError:
                    unverifiable.add(pid)
                else:
                    unverifiable.discard(pid)
                    if handle is not None:
                        held.append(handle)
            if not fresh and not unverifiable and all(_signalled(handle, 0) for handle in held):
                return True
            if time.monotonic() >= deadline:
                return False
            for handle in held:
                if not _signalled(handle, min(20, max(0, int((deadline - time.monotonic()) * 1000)))):
                    break
    finally:
        for handle in held:
            close(handle)


def job_running(job: int) -> bool:
    for pid in job_process_ids(job):
        try:
            handle = _hold(pid)
        except OSError:
            return True
        if handle is not None:
            with _owned_handle(handle):
                if not _signalled(handle, 0):
                    return True
    return False


def bytes_available(fd: int) -> int:
    import msvcrt

    available = _DWORD()
    ready = kernel32.PeekNamedPipe(msvcrt.get_osfhandle(fd), None, 0, None, byref(available), None)
    return available.value if ready else -1


def cancel_thread_io(thread_id: int) -> bool:
    thread = kernel32.OpenThread(_THREAD_TERMINATE, False, thread_id)
    if not thread:
        return False
    with _owned_handle(thread):
        return bool(kernel32.CancelSynchronousIo(thread))
