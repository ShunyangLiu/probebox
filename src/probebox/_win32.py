"""Native Windows calls for link-safe file access and process containment.

Imported only on Windows. Everything goes through ``ctypes``; nothing here needs a compiler,
so the package still installs without one.
"""

from __future__ import annotations

import ctypes
import os
import time
from ctypes import POINTER, byref, c_int, c_longlong, c_size_t, c_ulonglong, wintypes
from typing import NamedTuple

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

_HANDLE = wintypes.HANDLE
_BOOL = wintypes.BOOL
_DWORD = wintypes.DWORD
_INVALID_HANDLE = ctypes.c_void_p(-1).value

_GENERIC_READ = 0x80000000
_FILE_READ_ATTRIBUTES = 0x80
_READ_CONTROL = 0x20000
_SYNCHRONIZE = 0x100000
_SHARE_ALL = 0x1 | 0x2 | 0x4
_OPEN_EXISTING = 3
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
_FILE_NAME_NORMALIZED = 0x0
_FILE_NAME_OPENED = 0x8
_FILE_ATTRIBUTE_DIRECTORY = 0x10
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_FileAttributeTagInfo = 9

_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001
_THREAD_SUSPEND_RESUME = 0x0002
CREATE_SUSPENDED = 0x00000004
_TH32CS_SNAPTHREAD = 0x00000004
_JobObjectBasicAccountingInformation = 1
_JobObjectBasicProcessIdList = 3
_WIN32_ERROR_MORE_DATA = 234
_WAIT_TIMEOUT = 0x102
_SYNCHRONIZE = 0x00100000
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_JobObjectExtendedLimitInformation = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x1
_DACL_SECURITY_INFORMATION = 0x4
_TOKEN_QUERY = 0x0008
_TokenUser = 1
_TokenElevation = 20
_ERROR_SUCCESS = 0
_ERROR_NO_MORE_FILES = 18
_ACCESS_ALLOWED_ACE_TYPES = {0x0: 8, 0x9: 8, 0x5: 40, 0xA: 40}
# Adding files, removing, or re-permissioning a directory is what "writable" means here.
_WRITE_MASK = (0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000 | 0x2000000)
# Principals that stand for "more than this one account". A write grant to any of them is what a
# world-writable permission bit is on POSIX.
_SHARED_PRINCIPALS = {
    "S-1-1-0": "Everyone",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-4": "INTERACTIVE",
    "S-1-5-7": "ANONYMOUS LOGON",
    "S-1-5-3": "BATCH",
    "S-1-5-2": "NETWORK",
    "S-1-15-2-1": "ALL APPLICATION PACKAGES",
    "S-1-15-2-2": "ALL RESTRICTED APPLICATION PACKAGES",
}
ADMINISTRATORS = "S-1-5-32-544"


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", _DWORD), ("dwHighDateTime", _DWORD)]


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", _DWORD),
        ("ftCreationTime", _FILETIME),
        ("ftLastAccessTime", _FILETIME),
        ("ftLastWriteTime", _FILETIME),
        ("dwVolumeSerialNumber", _DWORD),
        ("nFileSizeHigh", _DWORD),
        ("nFileSizeLow", _DWORD),
        ("nNumberOfLinks", _DWORD),
        ("nFileIndexHigh", _DWORD),
        ("nFileIndexLow", _DWORD),
    ]


class _FILE_ATTRIBUTE_TAG_INFO(ctypes.Structure):
    _fields_ = [("FileAttributes", _DWORD), ("ReparseTag", _DWORD)]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", c_longlong),
        ("PerJobUserTimeLimit", c_longlong),
        ("LimitFlags", _DWORD),
        ("MinimumWorkingSetSize", c_size_t),
        ("MaximumWorkingSetSize", c_size_t),
        ("ActiveProcessLimit", _DWORD),
        ("Affinity", c_size_t),
        ("PriorityClass", _DWORD),
        ("SchedulingClass", _DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", c_size_t),
        ("JobMemoryLimit", c_size_t),
        ("PeakProcessMemoryUsed", c_size_t),
        ("PeakJobMemoryUsed", c_size_t),
    ]


class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", c_longlong),
        ("TotalKernelTime", c_longlong),
        ("ThisPeriodTotalUserTime", c_longlong),
        ("ThisPeriodTotalKernelTime", c_longlong),
        ("TotalPageFaultCount", _DWORD),
        ("TotalProcesses", _DWORD),
        ("ActiveProcesses", _DWORD),
        ("TotalTerminatedProcesses", _DWORD),
    ]


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", _DWORD),
        ("cntUsage", _DWORD),
        ("th32ThreadID", _DWORD),
        ("th32OwnerProcessID", _DWORD),
        ("tpBasePri", ctypes.c_long),
        ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", _DWORD),
    ]


kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, _DWORD, _DWORD, wintypes.LPVOID, _DWORD, _DWORD, _HANDLE]
kernel32.CreateFileW.restype = _HANDLE
kernel32.GetFileInformationByHandle.argtypes = [_HANDLE, POINTER(_BY_HANDLE_FILE_INFORMATION)]
kernel32.GetFileInformationByHandle.restype = _BOOL
kernel32.GetFileInformationByHandleEx.argtypes = [_HANDLE, c_int, wintypes.LPVOID, _DWORD]
kernel32.GetFileInformationByHandleEx.restype = _BOOL
kernel32.GetFinalPathNameByHandleW.argtypes = [_HANDLE, wintypes.LPWSTR, _DWORD, _DWORD]
kernel32.GetFinalPathNameByHandleW.restype = _DWORD
kernel32.CloseHandle.argtypes = [_HANDLE]
kernel32.CloseHandle.restype = _BOOL
kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
kernel32.CreateJobObjectW.restype = _HANDLE
kernel32.SetInformationJobObject.argtypes = [_HANDLE, c_int, wintypes.LPVOID, _DWORD]
kernel32.SetInformationJobObject.restype = _BOOL
kernel32.OpenProcess.argtypes = [_DWORD, _BOOL, _DWORD]
kernel32.OpenProcess.restype = _HANDLE
kernel32.AssignProcessToJobObject.argtypes = [_HANDLE, _HANDLE]
kernel32.AssignProcessToJobObject.restype = _BOOL
kernel32.TerminateJobObject.argtypes = [_HANDLE, ctypes.c_uint]
kernel32.TerminateJobObject.restype = _BOOL
kernel32.QueryInformationJobObject.argtypes = [_HANDLE, c_int, wintypes.LPVOID, _DWORD, POINTER(_DWORD)]
kernel32.QueryInformationJobObject.restype = _BOOL
kernel32.WaitForMultipleObjects.argtypes = [_DWORD, POINTER(_HANDLE), _BOOL, _DWORD]
kernel32.WaitForMultipleObjects.restype = _DWORD
kernel32.WaitForSingleObject.argtypes = [_HANDLE, _DWORD]
kernel32.WaitForSingleObject.restype = _DWORD
kernel32.CreateToolhelp32Snapshot.argtypes = [_DWORD, _DWORD]
kernel32.CreateToolhelp32Snapshot.restype = _HANDLE
kernel32.Thread32First.argtypes = [_HANDLE, POINTER(_THREADENTRY32)]
kernel32.Thread32First.restype = _BOOL
kernel32.Thread32Next.argtypes = [_HANDLE, POINTER(_THREADENTRY32)]
kernel32.Thread32Next.restype = _BOOL
kernel32.OpenThread.argtypes = [_DWORD, _BOOL, _DWORD]
kernel32.OpenThread.restype = _HANDLE
kernel32.ResumeThread.argtypes = [_HANDLE]
kernel32.ResumeThread.restype = _DWORD
kernel32.GetCurrentProcess.restype = _HANDLE
kernel32.LocalFree.argtypes = [wintypes.LPVOID]
kernel32.LocalFree.restype = wintypes.LPVOID
advapi32.GetSecurityInfo.argtypes = [
    _HANDLE, c_int, _DWORD, POINTER(wintypes.LPVOID), POINTER(wintypes.LPVOID),
    POINTER(wintypes.LPVOID), POINTER(wintypes.LPVOID), POINTER(wintypes.LPVOID)]
advapi32.GetSecurityInfo.restype = _DWORD
advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, POINTER(wintypes.LPWSTR)]
advapi32.ConvertSidToStringSidW.restype = _BOOL
advapi32.GetAce.argtypes = [wintypes.LPVOID, _DWORD, POINTER(wintypes.LPVOID)]
advapi32.GetAce.restype = _BOOL
advapi32.OpenProcessToken.argtypes = [_HANDLE, _DWORD, POINTER(_HANDLE)]
advapi32.OpenProcessToken.restype = _BOOL
advapi32.GetTokenInformation.argtypes = [_HANDLE, c_int, wintypes.LPVOID, _DWORD, POINTER(_DWORD)]
advapi32.GetTokenInformation.restype = _BOOL


class ObjectInfo(NamedTuple):
    """What an open handle says about its object: never less strict than the path suggests."""

    attributes: int
    links: int
    size: int
    reparse_tag: int

    @property
    def is_directory(self) -> bool:
        return bool(self.attributes & _FILE_ATTRIBUTE_DIRECTORY) and not self.is_link

    @property
    def is_regular_file(self) -> bool:
        return not self.attributes & _FILE_ATTRIBUTE_DIRECTORY and not self.is_link

    @property
    def is_link(self) -> bool:
        """A symbolic link, a junction, or any other reparse point."""
        return bool(self.attributes & _FILE_ATTRIBUTE_REPARSE_POINT) or self.reparse_tag != 0


def _winerror() -> OSError:
    return ctypes.WinError(ctypes.get_last_error())


def extended_path(path: str | os.PathLike[str]) -> str:
    """An absolute path in the ``\\\\?`` form, for which Windows skips its name normalization.

    Without it the last component named ``NUL``, ``CON``, ``COM1`` and the like opens a device
    whatever directory it sits in, and trailing dots and spaces are silently dropped.
    """
    text = os.path.abspath(os.fspath(path))
    if text.startswith("\\\\?\\"):
        return text
    if text.startswith("\\\\"):
        return "\\\\?\\UNC" + text[1:]
    return "\\\\?\\" + text


def final_path(handle: int) -> str:
    """The true path of an open object, with every link resolved; ``\\\\?`` form."""
    error = None
    for flags in (_FILE_NAME_NORMALIZED, _FILE_NAME_OPENED):
        size = 512
        for _ in range(4):
            buffer = ctypes.create_unicode_buffer(size)
            written = kernel32.GetFinalPathNameByHandleW(handle, buffer, size, flags)
            if written == 0:
                error = _winerror()
                break
            if written < size:
                return buffer.value
            size = written + 1
    raise error or OSError("unable to resolve the true path of an open object")


def open_object(path: str | os.PathLike[str], *, read: bool = False, security: bool = False) -> tuple[int, ObjectInfo, str]:
    """Open an object without following it if it is a link, and describe it through the handle.

    The description comes from the handle itself, so it is about exactly what was opened, not
    about whatever later sits at the path.
    """
    access = _FILE_READ_ATTRIBUTES | _SYNCHRONIZE | (_GENERIC_READ if read else 0) | (_READ_CONTROL if security else 0)
    handle = kernel32.CreateFileW(
        extended_path(path), access, _SHARE_ALL, None, _OPEN_EXISTING,
        _FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS
        | (_FILE_FLAG_SEQUENTIAL_SCAN if read else 0), None)
    if not handle or handle == _INVALID_HANDLE:
        raise _winerror()
    try:
        information = _BY_HANDLE_FILE_INFORMATION()
        if not kernel32.GetFileInformationByHandle(handle, byref(information)):
            raise _winerror()
        tag = _FILE_ATTRIBUTE_TAG_INFO()
        # A file system without reparse points reports the attribute only and rejects this query.
        reparse_tag = tag.ReparseTag if kernel32.GetFileInformationByHandleEx(
            handle, _FileAttributeTagInfo, byref(tag), ctypes.sizeof(tag)) else 0
        return (handle,
                ObjectInfo(information.dwFileAttributes, information.nNumberOfLinks,
                           (information.nFileSizeHigh << 32) | information.nFileSizeLow, reparse_tag),
                final_path(handle))
    except BaseException:
        kernel32.CloseHandle(handle)
        raise


def close(handle: int) -> None:
    kernel32.CloseHandle(handle)


def read_stream(handle: int):
    """Wrap an open read handle as a binary file; closing the file closes the handle.

    Ownership moves exactly once at each step, so a failure never leaves the handle open and
    never closes one that another thread may already have been given.
    """
    import msvcrt

    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel32.CloseHandle(handle)  # Still ours: the descriptor was not created.
        raise
    try:
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)  # Closing the descriptor closes the handle.
        raise


def _sid_text(sid: int) -> str:
    text = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid, byref(text)):
        raise _winerror()
    try:
        return text.value
    finally:
        kernel32.LocalFree(ctypes.cast(text, wintypes.LPVOID))


def security(handle: int) -> tuple[str, list[str]]:
    """The owner of an open object and the shared principals that may write to it."""
    owner, dacl, descriptor = wintypes.LPVOID(), wintypes.LPVOID(), wintypes.LPVOID()
    code = advapi32.GetSecurityInfo(
        handle, _SE_FILE_OBJECT, _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
        byref(owner), None, byref(dacl), None, byref(descriptor))
    if code != _ERROR_SUCCESS:
        raise ctypes.WinError(code)
    try:
        # No access list at all grants everyone everything, which counts as shared.
        if dacl.value is None:
            return _sid_text(owner.value), ["no access list"]
        count = ctypes.c_ushort.from_address(dacl.value + 4).value
        writers: list[str] = []
        for index in range(count):
            ace = wintypes.LPVOID()
            if not advapi32.GetAce(dacl, index, byref(ace)):
                raise _winerror()
            ace_type = ctypes.c_ubyte.from_address(ace.value).value
            offset = _ACCESS_ALLOWED_ACE_TYPES.get(ace_type)
            if offset is None:  # Deny, audit and other ACE types grant nothing.
                continue
            mask = _DWORD.from_address(ace.value + 4).value
            if not mask & _WRITE_MASK:
                continue
            principal = _sid_text(ace.value + offset)
            label = _SHARED_PRINCIPALS.get(principal)
            if label is not None and label not in writers:
                writers.append(label)
        return _sid_text(owner.value), writers
    finally:
        kernel32.LocalFree(descriptor)


def current_user() -> tuple[str, bool]:
    """The current process user's identifier, and whether the process runs elevated."""
    token = _HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_QUERY, byref(token)):
        raise _winerror()
    try:
        needed = _DWORD()
        advapi32.GetTokenInformation(token, _TokenUser, None, 0, byref(needed))
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, _TokenUser, buffer, needed, byref(needed)):
            raise _winerror()
        user = _sid_text(ctypes.c_void_p.from_buffer(buffer).value)
        elevation = _DWORD()
        if not advapi32.GetTokenInformation(token, _TokenElevation, byref(elevation), ctypes.sizeof(elevation), byref(needed)):
            raise _winerror()
        return user, bool(elevation.value)
    finally:
        kernel32.CloseHandle(token)


def create_kill_on_close_job() -> int:
    """A job whose processes all end when its last handle closes, even if this process dies."""
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise _winerror()
    limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(job, _JobObjectExtendedLimitInformation, byref(limits), ctypes.sizeof(limits)):
        error = _winerror()
        kernel32.CloseHandle(job)
        raise error
    return job


def assign_process_to_job(job: int, pid: int) -> None:
    process = kernel32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid)
    if not process:
        raise _winerror()
    try:
        if not kernel32.AssignProcessToJobObject(job, process):
            raise _winerror()
    finally:
        kernel32.CloseHandle(process)


def resume_process(pid: int) -> None:
    """Resume the one thread of a process that was created suspended.

    A process created suspended cannot have started anything, so it must own exactly one thread:
    the one waiting to run. Anything else means the process is not the child just created.
    """
    snapshot = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
    if not snapshot or snapshot == _INVALID_HANDLE:
        raise _winerror()
    threads: list[int] = []
    try:
        entry = _THREADENTRY32()
        entry.dwSize = ctypes.sizeof(entry)
        more = kernel32.Thread32First(snapshot, byref(entry))
        if not more and ctypes.get_last_error() != _ERROR_NO_MORE_FILES:
            raise _winerror()
        while more:
            if entry.th32OwnerProcessID == pid:
                threads.append(entry.th32ThreadID)
            more = kernel32.Thread32Next(snapshot, byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    if len(threads) != 1:
        raise OSError(f"a child created suspended must own one thread, not {len(threads)}")
    thread = kernel32.OpenThread(_THREAD_SUSPEND_RESUME, False, threads[0])
    if not thread:
        raise _winerror()
    try:
        if kernel32.ResumeThread(thread) == 0xFFFFFFFF:
            raise _winerror()
    finally:
        kernel32.CloseHandle(thread)


def terminate_job(job: int, exit_code: int = 1) -> None:
    """End every process in the job, descendants included."""
    if not kernel32.TerminateJobObject(job, exit_code):
        raise _winerror()


def job_process_ids(job: int) -> list[int]:
    """The processes in the job at this moment, by id."""
    capacity = 16
    while True:
        buffer = ctypes.create_string_buffer(8 + capacity * ctypes.sizeof(ctypes.c_size_t))
        if kernel32.QueryInformationJobObject(job, _JobObjectBasicProcessIdList, buffer, len(buffer), None):
            count = int.from_bytes(buffer.raw[4:8], "little")  # NumberOfProcessIdsInList
            return [(ctypes.c_size_t).from_buffer_copy(buffer.raw[offset:offset + 8]).value
                    for offset in range(8, 8 + 8 * count, 8)]
        if ctypes.get_last_error() != _WIN32_ERROR_MORE_DATA:
            raise _winerror()
        capacity *= 4  # More processes joined the job than the list had room for.


def hold_processes(pids: list[int]) -> list[int]:
    """A waitable handle on each of these processes that is still there to be held."""
    held = []
    for pid in pids:
        handle = kernel32.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle:
            held.append(handle)  # One that could not be opened has already exited.
    return held


def wait_exited(handles: list[int], timeout_ms: int) -> bool:
    """Wait until every held process has exited. False if the wait ran out first.

    A process handle is signalled exactly when that process has finished exiting, which
    is the only state that counts as gone.
    """
    deadline = time.monotonic() + timeout_ms / 1000
    remaining = [handle for handle in handles if not _signalled(handle, 0)]
    while remaining:
        # WaitForMultipleObjects takes at most 64 handles, so a large tree is waited on in groups.
        for start in range(0, len(remaining), 64):
            group = (_HANDLE * min(64, len(remaining) - start))(*remaining[start:start + 64])
            outcome = kernel32.WaitForMultipleObjects(
                len(group), group, True, _milliseconds_left(deadline))
            if outcome not in (0, _WAIT_TIMEOUT):
                raise _winerror()
        remaining = [handle for handle in remaining if not _signalled(handle, 0)]
        if remaining and time.monotonic() >= deadline:
            return False
    return True


def _milliseconds_left(deadline: float) -> int:
    return max(0, int((deadline - time.monotonic()) * 1000))


def _signalled(handle: int, timeout_ms: int) -> bool:
    outcome = kernel32.WaitForSingleObject(handle, timeout_ms)
    if outcome == 0:
        return True
    if outcome == _WAIT_TIMEOUT:
        return False
    raise _winerror()


def end_job(job: int, timeout_ms: int) -> bool:
    """End every process in the job and wait for them to have exited.

    A job stops counting a process as active as soon as its termination starts, while the
    process itself is still running for a moment. Holding a handle on each process before
    the job is ended is what makes the wait mean "exited" rather than "told to exit".
    """
    held = hold_processes(job_process_ids(job))
    try:
        terminate_job(job)
        return wait_exited(held, timeout_ms)
    finally:
        for handle in held:
            kernel32.CloseHandle(handle)


def job_active_processes(job: int) -> int:
    accounting = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
    if not kernel32.QueryInformationJobObject(
            job, _JobObjectBasicAccountingInformation, byref(accounting), ctypes.sizeof(accounting), None):
        raise _winerror()
    return accounting.ActiveProcesses
