"""Native Windows calls for link-safe file access and process containment.

Imported only on Windows. Everything goes through ``ctypes``; nothing here needs a compiler,
so the package still installs without one. The rules for reading identifiers and access lists
are pure functions in ``probebox._acl``; this module only obtains the bytes.
"""

from __future__ import annotations

import ctypes
import os
import time
from ctypes import POINTER, byref, c_int, c_longlong, c_size_t, c_ulonglong, wintypes
from typing import NamedTuple

from probebox import _acl

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

_HANDLE = wintypes.HANDLE
_BOOL = wintypes.BOOL
_DWORD = wintypes.DWORD
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_ERROR_INVALID_PARAMETER = 87
_ERROR_ACCESS_DENIED = 5

_GENERIC_READ = 0x80000000
_FILE_LIST_DIRECTORY = 0x0001
_FILE_READ_ATTRIBUTES = 0x80
_READ_CONTROL = 0x20000
_SYNCHRONIZE = 0x00100000
_SHARE_ALL = 0x1 | 0x2 | 0x4
_SHARE_PINNED = 0x1 | 0x2  # Share reads and writes, not delete/rename, so the directory stays pinned.
_OPEN_EXISTING = 3
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
_FILE_NAME_NORMALIZED = 0x0
_FILE_NAME_OPENED = 0x8
_FILE_ATTRIBUTE_DIRECTORY = 0x10
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_FileAttributeTagInfo = 9
_MAX_ACL_BYTES = 1024 * 1024

_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_THREAD_SUSPEND_RESUME = 0x0002
_THREAD_TERMINATE = 0x0001
CREATE_SUSPENDED = 0x00000004
_TH32CS_SNAPTHREAD = 0x00000004
_JobObjectBasicAccountingInformation = 1
_JobObjectBasicProcessIdList = 3
_JobObjectExtendedLimitInformation = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_WIN32_ERROR_MORE_DATA = 234
_WAIT_TIMEOUT = 0x102
_WAIT_OBJECT_0 = 0

_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x1
_DACL_SECURITY_INFORMATION = 0x4
_TOKEN_QUERY = 0x0008
_TokenUser = 1
_TokenElevation = 20
_TokenLogonSid = 28
_ERROR_SUCCESS = 0
_ERROR_NO_MORE_FILES = 18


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
kernel32.CancelSynchronousIo.argtypes = [_HANDLE]
kernel32.CancelSynchronousIo.restype = _BOOL
kernel32.WaitForMultipleObjects.argtypes = [_DWORD, POINTER(_HANDLE), _BOOL, _DWORD]
kernel32.WaitForMultipleObjects.restype = _DWORD
kernel32.WaitForSingleObject.argtypes = [_HANDLE, _DWORD]
kernel32.WaitForSingleObject.restype = _DWORD
kernel32.PeekNamedPipe.argtypes = [_HANDLE, wintypes.LPVOID, _DWORD, POINTER(_DWORD), POINTER(_DWORD), wintypes.LPVOID]
kernel32.PeekNamedPipe.restype = _BOOL
kernel32.GetCurrentProcess.restype = _HANDLE
kernel32.LocalFree.argtypes = [wintypes.LPVOID]
kernel32.LocalFree.restype = wintypes.LPVOID
advapi32.GetSecurityInfo.argtypes = [
    _HANDLE, c_int, _DWORD, POINTER(wintypes.LPVOID), POINTER(wintypes.LPVOID),
    POINTER(wintypes.LPVOID), POINTER(wintypes.LPVOID), POINTER(wintypes.LPVOID)]
advapi32.GetSecurityInfo.restype = _DWORD
advapi32.OpenProcessToken.argtypes = [_HANDLE, _DWORD, POINTER(_HANDLE)]
advapi32.OpenProcessToken.restype = _BOOL
advapi32.GetTokenInformation.argtypes = [_HANDLE, c_int, wintypes.LPVOID, _DWORD, POINTER(_DWORD)]
advapi32.GetTokenInformation.restype = _BOOL

SYSTEM = _acl.SYSTEM
ADMINISTRATORS = _acl.ADMINISTRATORS
CREATOR_OWNER = _acl.CREATOR_OWNER


class ObjectInfo(NamedTuple):
    """What an open handle says about its object: never less strict than the path suggests."""

    attributes: int
    links: int
    size: int
    reparse_tag: int
    volume: int
    file_id: int

    @property
    def identity(self) -> tuple[int, int]:
        """Volume and file identifier: the object itself, whatever path names it now."""
        return self.volume, self.file_id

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


def describe(handle: int) -> ObjectInfo:
    """What the open object is, read from the handle: its kind, how many names it has, its size,
    and the volume and identifier that are the object itself whatever path names it now."""
    information = _BY_HANDLE_FILE_INFORMATION()
    if not kernel32.GetFileInformationByHandle(handle, byref(information)):
        raise _winerror()
    tag = _FILE_ATTRIBUTE_TAG_INFO()
    # A file system without reparse points reports the attribute only and rejects this query.
    reparse_tag = tag.ReparseTag if kernel32.GetFileInformationByHandleEx(
        handle, _FileAttributeTagInfo, byref(tag), ctypes.sizeof(tag)) else 0
    return ObjectInfo(information.dwFileAttributes, information.nNumberOfLinks,
                      (information.nFileSizeHigh << 32) | information.nFileSizeLow, reparse_tag,
                      information.dwVolumeSerialNumber,
                      (information.nFileIndexHigh << 32) | information.nFileIndexLow)


def open_object(path: str | os.PathLike[str], *, read: bool = False,
                security: bool = False, pin_dir: bool = False) -> tuple[int, ObjectInfo, str]:
    """Open an object without following it if it is a link, and describe it through the handle.

    The description comes from the handle itself, so it is about exactly what was opened, not
    about whatever later sits at the path. The true path is asked for first, so that nothing
    else reported is older than the name the object was found under. When ``pin_dir`` is True,
    the directory is opened with ``FILE_LIST_DIRECTORY`` and without ``FILE_SHARE_DELETE``, so
    neither the directory nor its ancestors can be renamed or removed while the handle is held.
    """
    access = (_FILE_READ_ATTRIBUTES | _SYNCHRONIZE
              | (_FILE_LIST_DIRECTORY if pin_dir else 0)
              | (_GENERIC_READ if read else 0)
              | (_READ_CONTROL if security else 0))
    share = _SHARE_PINNED if pin_dir else _SHARE_ALL
    handle = kernel32.CreateFileW(
        extended_path(path), access, share, None, _OPEN_EXISTING,
        _FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS
        | (_FILE_FLAG_SEQUENTIAL_SCAN if read else 0), None)
    if not handle or handle == _INVALID_HANDLE:
        raise _winerror()
    try:
        final = final_path(handle)
        return handle, describe(handle), final
    except BaseException:
        kernel32.CloseHandle(handle)
        raise


def path_identity(path: str | os.PathLike[str]) -> tuple[int, int] | None:
    """Volume and file identifier matching ``ObjectInfo.identity`` (follows links on ``path``)."""
    handle = kernel32.CreateFileW(
        extended_path(path), _FILE_READ_ATTRIBUTES | _SYNCHRONIZE, _SHARE_ALL, None, _OPEN_EXISTING,
        _FILE_FLAG_BACKUP_SEMANTICS, None)
    if not handle or handle == _INVALID_HANDLE:
        return None
    try:
        return describe(handle).identity
    except OSError:
        return None
    finally:
        kernel32.CloseHandle(handle)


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


def _sid_bytes(pointer: int) -> bytes:
    """Copy the identifier at ``pointer``, trusting nothing past its own stated length."""
    count = ctypes.c_ubyte.from_address(pointer + 1).value
    if count > 15:
        raise OSError("implausible identifier length")
    return ctypes.string_at(pointer, 8 + 4 * count)


def security_bytes(handle: int) -> tuple[bytes, bytes | None]:
    """The owner's identifier and the access list of an open object, as bytes; no list is None."""
    owner, dacl, descriptor = wintypes.LPVOID(), wintypes.LPVOID(), wintypes.LPVOID()
    code = advapi32.GetSecurityInfo(
        handle, _SE_FILE_OBJECT, _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
        byref(owner), None, byref(dacl), None, byref(descriptor))
    if code != _ERROR_SUCCESS:
        raise ctypes.WinError(code)
    try:
        acl: bytes | None = None
        if dacl.value is not None:
            size = ctypes.c_ushort.from_address(dacl.value + 2).value
            if not 8 <= size <= _MAX_ACL_BYTES:
                raise OSError("access list size is not plausible")
            acl = ctypes.string_at(dacl.value, size)
        return _sid_bytes(owner.value), acl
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
        user = _acl.parse_sid(_sid_bytes(ctypes.c_void_p.from_buffer(buffer).value))
        elevation = _DWORD()
        if not advapi32.GetTokenInformation(token, _TokenElevation, byref(elevation), ctypes.sizeof(elevation), byref(needed)):
            raise _winerror()
        return user, bool(elevation.value)
    finally:
        kernel32.CloseHandle(token)


def current_logon_sid() -> str | None:
    """This process's exact logon session SID (``S-1-5-5-...``), or None if the token has none."""
    token = _HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_QUERY, byref(token)):
        return None
    try:
        needed = _DWORD()
        advapi32.GetTokenInformation(token, _TokenLogonSid, None, 0, byref(needed))
        if not needed.value:
            return None
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, _TokenLogonSid, buffer, needed, byref(needed)):
            return None
        count = int.from_bytes(buffer.raw[:4], "little")
        if count < 1:
            return None
        # TOKEN_GROUPS layout: DWORD GroupCount, [padding to pointer alignment], PSID Sid, DWORD Attributes.
        sid_ptr = ctypes.c_void_p.from_buffer(buffer, ctypes.sizeof(ctypes.c_void_p)).value
        return _acl.parse_sid(_sid_bytes(sid_ptr)) if sid_ptr else None
    except (OSError, ValueError):
        return None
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
    """End every process currently in the job, descendants included."""
    if not kernel32.TerminateJobObject(job, exit_code):
        raise _winerror()


def job_process_ids(job: int) -> list[int]:
    """The processes in the job at this moment, by id. One that has exited stays listed while
    a handle to it is open, so this is not a count of running processes."""
    stride = ctypes.sizeof(ctypes.c_size_t)
    capacity = 16
    while True:
        buffer = ctypes.create_string_buffer(8 + capacity * stride)
        if kernel32.QueryInformationJobObject(job, _JobObjectBasicProcessIdList, buffer, len(buffer), None):
            count = int.from_bytes(buffer.raw[4:8], "little")  # NumberOfProcessIdsInList
            return [int.from_bytes(buffer.raw[offset:offset + stride], "little")
                    for offset in range(8, 8 + stride * count, stride)]
        if ctypes.get_last_error() != _WIN32_ERROR_MORE_DATA:
            raise _winerror()
        capacity *= 4  # More processes joined the job than the list had room for.


def _hold(pid: int) -> int | None:
    """A waitable handle on a process; None when it has already exited.

    Raises when the process is there but may not be opened: it exists and is not proven ended.
    """
    handle = kernel32.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if handle:
        return handle
    error = ctypes.get_last_error()
    if error == _ERROR_INVALID_PARAMETER:
        return None  # No such process any more.
    raise ctypes.WinError(error)


def _signalled(handle: int, timeout_ms: int) -> bool:
    outcome = kernel32.WaitForSingleObject(handle, timeout_ms)
    if outcome == _WAIT_OBJECT_0:
        return True  # A process handle is signalled exactly when the process has finished exiting.
    if outcome == _WAIT_TIMEOUT:
        return False
    raise _winerror()


def _milliseconds_left(deadline: float) -> int:
    return max(0, int((deadline - time.monotonic()) * 1000))


def end_job(job: int, timeout_ms: int) -> bool:
    """End every process in the job and wait for them to have exited.

    Returns True only when every process that was in the job is known to have exited. False means
    that could not be proven in time: a process was still running, or one was there and could not
    be opened to wait on.

    A job stops counting a process as active as soon as its termination starts, while the process
    itself is still running for a moment. Holding a handle on each process and waiting for that
    handle to be signalled is what makes the wait mean "exited" rather than "told to exit". A
    process that joins after the first call is ended by the next one, so the job is listed again
    until nothing new appears.
    """
    deadline = time.monotonic() + max(0, timeout_ms) / 1000
    held: list[int] = []
    seen: set[int] = set()
    unverifiable: set[int] = set()
    try:
        while True:
            fresh = [pid for pid in job_process_ids(job) if pid not in seen]
            if fresh:
                terminate_job(job)
            for pid in fresh:
                seen.add(pid)
                try:
                    handle = _hold(pid)
                except OSError:
                    unverifiable.add(pid)
                else:
                    if handle is not None:
                        held.append(handle)
            for pid in list(unverifiable):  # It may have exited meanwhile, or become openable.
                try:
                    handle = _hold(pid)
                except OSError:
                    continue
                unverifiable.discard(pid)
                if handle is not None:
                    held.append(handle)
            # Require a clean re-enumeration with zero newly joined PIDs after termination before
            # concluding the job is empty: a descendant could join between snapshot and terminate.
            if not fresh and not any(not _signalled(handle, 0) for handle in held) and not unverifiable:
                return True
            if time.monotonic() >= deadline:
                return False
            # Wait on the first still-running process for a moment instead of spinning; if every
            # held handle already exited on a pass that saw `fresh`, loop right away to re-list.
            for handle in held:
                if not _signalled(handle, min(20, _milliseconds_left(deadline))):
                    break
    finally:
        for handle in held:
            kernel32.CloseHandle(handle)


def job_running(job: int) -> bool:
    """Whether any process in the job has not exited. One that cannot be examined counts as running."""
    for pid in job_process_ids(job):
        try:
            handle = _hold(pid)
        except OSError:
            return True
        if handle is None:
            continue
        try:
            if not _signalled(handle, 0):
                return True
        finally:
            kernel32.CloseHandle(handle)
    return False


def bytes_available(fd: int) -> int:
    """Bytes waiting to be read on a pipe: 0 when none, -1 when its write end is closed."""
    import msvcrt

    available = _DWORD()
    if not kernel32.PeekNamedPipe(msvcrt.get_osfhandle(fd), None, 0, None, byref(available), None):
        return -1
    return available.value


def cancel_thread_io(thread_id: int) -> bool:
    """Interrupt a blocking read or write going on in that thread. False if it could not be reached."""
    thread = kernel32.OpenThread(_THREAD_TERMINATE, False, thread_id)
    if not thread:
        return False
    try:
        return bool(kernel32.CancelSynchronousIo(thread))
    finally:
        kernel32.CloseHandle(thread)
