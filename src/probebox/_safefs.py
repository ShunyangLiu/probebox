"""Bounded access to local files that never follows a link and reads through verified handles.

Nothing is concluded from a path alone. A file is read only from a handle that is itself a
regular file, reached without traversing a symbolic link, a junction or any other reparse
point, so an entry swapped between listing and reading cannot redirect the read. Untrusted
input must also have a single name: a hard link is refused. POSIX opens each component with
``O_NOFOLLOW`` relative to its parent and works through that descriptor from then on; Windows
opens with ``FILE_FLAG_OPEN_REPARSE_POINT`` and checks, through the handle, the object's
attributes and its true path.

An opened directory is kept and used for everything done below it. Closing it and reopening
the same path later would prove nothing about what the second open reached.
"""

from __future__ import annotations

import ctypes
import errno
import os
import stat
import sys
import weakref
from collections.abc import Iterator
from typing import NamedTuple

from probebox._acl import (
    ADMINISTRATORS,
    CREATOR_OWNER,
    OWNER_RIGHTS,
    PRINCIPAL_NAMES,
    SYSTEM,
    Ace,
    AclError,
    parse_acl,
    parse_sid,
)

if os.name == "nt":
    from probebox import _win32

FILE = "file"
DIR = "dir"
LINK = "link"
OTHER = "other"
ANY_SIZE = 2**63 - 1


class SafeFsError(ValueError):
    """An object was refused before any of its content was read.

    ``reason`` is a fixed word for callers to branch on: ``missing``, ``link``, ``escape``
    (reached somewhere other than where it was asked for), ``special`` (not a regular file or a
    directory), ``not-a-directory``, ``limit``, ``unverifiable`` (it is there but could not be
    examined), ``unsafe-name``, ``unavailable``. The message is for people.
    """

    def __init__(self, message: str, reason: str = "special", *, withdrawn: bool = False):
        super().__init__(message)
        self.reason = reason
        self.withdrawn = withdrawn


class Ownership(NamedTuple):
    """Who owns an object, and whether accounts other than its owner may write to it."""

    owner: str
    shared_writable: bool
    detail: str = ""


def _kind_from_mode(mode: int) -> str:
    if stat.S_ISLNK(mode):
        return LINK
    if stat.S_ISDIR(mode):
        return DIR
    return FILE if stat.S_ISREG(mode) else OTHER


def _is_reparse_point(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_reparse_tag", 0) or getattr(info, "st_file_attributes", 0) & 0x400)


def _check_file(size: int, links: int, maximum: int, kind_error: str, size_error: str, single_link: bool) -> None:
    """A handle is accepted only as a regular file within the byte limit and, by default, with
    one name. ``single_link`` is dropped only for a file that another name cannot make less
    trustworthy, such as one published under a second name for a moment."""
    if links < 1:
        raise SafeFsError(_WITHDRAWN_FILE, "missing", withdrawn=True)
    if single_link and links != 1:
        raise SafeFsError(kind_error, "special")
    if size > maximum:
        raise SafeFsError(size_error, "limit")


def _check_name(name: str) -> None:
    """A single component: nothing that could name an object outside the directory."""
    if (not isinstance(name, str) or not name or name in (".", "..") or "/" in name or "\\" in name
            or "\0" in name):
        raise SafeFsError("unsafe name", "unsafe-name")


def _is_gone(error: OSError) -> bool:
    return isinstance(error, FileNotFoundError) or getattr(error, "winerror", None) == 2


class _Opened:
    def __enter__(self):
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


if os.name != "nt":

    def _posix_extended_acl_reason(fd: int) -> str:
        """Fail closed if an open POSIX directory carries an extended ACL that may grant writes."""
        if sys.platform == "darwin":
            try:
                libc = ctypes.CDLL(None, use_errno=True)
                libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
                libc.acl_get_fd_np.restype = ctypes.c_void_p
                libc.acl_free.argtypes = [ctypes.c_void_p]
                libc.acl_free.restype = ctypes.c_int
                ctypes.set_errno(0)
                acl = libc.acl_get_fd_np(fd, 0x100)  # ACL_TYPE_EXTENDED
                if acl:
                    libc.acl_free(acl)
                    return "extended macOS ACL present"
                err = ctypes.get_errno()
                if err in (0, errno.ENOENT, errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP)):
                    return ""
                return f"extended ACL could not be verified (errno {err})"
            except (OSError, AttributeError):
                return ""
        if hasattr(os, "listxattr"):
            try:
                attrs = os.listxattr(fd)
            except OSError as error:
                if error.errno in (errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP), errno.ENOSYS, errno.ENODATA if hasattr(errno, "ENODATA") else -1):
                    return ""
                return f"extended ACL could not be verified ({type(error).__name__})"
            if "system.posix_acl_access" in attrs:
                return "extended POSIX ACL present"
        return ""

    class OpenedFile(_Opened):
        """A regular file held open by descriptor, never reached through a link."""

        def __init__(self, fd: int):
            self.fd = fd
            self._stream = None
            self._single_link = True

        @classmethod
        def _take(cls, fd: int, *, maximum: int, kind_error: str, size_error: str, single_link: bool) -> OpenedFile:
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise SafeFsError(kind_error, "special")
                _check_file(info.st_size, info.st_nlink, maximum, kind_error, size_error, single_link)
                child = cls(fd)
                child._single_link = single_link
                return child
            except BaseException:
                os.close(fd)
                raise

        @classmethod
        def _open_fd(cls, name: str, directory_fd: int | None) -> int:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            try:
                return os.open(name, flags) if directory_fd is None else os.open(name, flags, dir_fd=directory_fd)
            except FileNotFoundError as error:
                raise SafeFsError("no such file", "missing") from error
            except OSError as error:
                if error.errno == errno.ELOOP:
                    raise SafeFsError("linked or special file", "link") from error
                raise

        @classmethod
        def open(cls, path, *, maximum: int, kind_error: str, size_error: str) -> OpenedFile:
            if not hasattr(os, "O_NOFOLLOW"):
                raise SafeFsError("safe filesystem reader unavailable on this platform", "unavailable")
            return cls._take(cls._open_fd(os.fspath(path), None), maximum=maximum, kind_error=kind_error,
                             size_error=size_error, single_link=True)

        def read(self, *, maximum: int) -> bytes:
            info = os.fstat(self.fd)
            if not stat.S_ISREG(info.st_mode):
                raise SafeFsError("linked or special file", "special")
            _check_file(info.st_size, info.st_nlink, maximum, "linked or special file", "file byte limit exceeded",
                        self._single_link)
            if self._stream is None:
                self._stream = os.fdopen(self.fd, "rb")
            data = self._stream.read(maximum + 1)
            if len(data) > maximum:
                raise SafeFsError("file byte limit exceeded", "limit")
            return data

        def ownership(self) -> Ownership:
            return Ownership(str(os.fstat(self.fd).st_uid), False)

        def close(self) -> None:
            if self._stream is not None:
                self._stream, stream = None, self._stream
                stream.close()
            else:
                os.close(self.fd)

    class OpenedDir(_Opened):
        """A directory held open by descriptor; children are opened relative to it."""

        def __init__(self, fd: int, location: str):
            self.fd = fd
            self.location = location
            info = os.fstat(fd)
            self.identity = (info.st_dev, info.st_ino)

        @classmethod
        def open(cls, path) -> OpenedDir:
            if not hasattr(os, "O_NOFOLLOW") or os.scandir not in os.supports_fd:
                raise SafeFsError("safe filesystem reader unavailable on this platform", "unavailable")
            try:
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError as error:
                if error.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SafeFsError("expected a directory", "link" if error.errno == errno.ELOOP else "not-a-directory") from error
                raise
            try:
                return cls(fd, os.path.abspath(os.fspath(path)))
            except BaseException:
                os.close(fd)
                raise

        def entries(self) -> Iterator[tuple[str, str]]:
            with os.scandir(self.fd) as listing:
                for entry in listing:
                    try:
                        mode = entry.stat(follow_symlinks=False).st_mode
                    except FileNotFoundError:
                        continue  # Gone between listing and examining: nothing is reported for it.
                    yield entry.name, _kind_from_mode(mode)

        def open_child_dir(self, name: str, *, spelled: bool = False) -> OpenedDir:
            _check_name(name)
            try:
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.fd)
            except FileNotFoundError as error:
                raise SafeFsError("no such directory", "missing") from error
            except OSError as error:
                if error.errno in (errno.ELOOP, errno.ENOTDIR):
                    # Some systems say "not a directory" of a link where none may be followed.
                    try:
                        kind = _kind_from_mode(os.stat(name, dir_fd=self.fd, follow_symlinks=False).st_mode)
                    except OSError:
                        raise SafeFsError("not a directory", "not-a-directory") from error
                    raise SafeFsError("links and special files are not accepted" if kind == LINK else "not a directory",
                                      "link" if kind == LINK else "not-a-directory") from error
                raise
            try:
                return OpenedDir(fd, os.path.join(self.location, name))
            except BaseException:
                os.close(fd)
                raise

        def open_file(self, name: str, *, maximum: int = ANY_SIZE, size_error: str = "file byte limit exceeded",
                      single_link: bool = True) -> OpenedFile:
            _check_name(name)
            return OpenedFile._take(OpenedFile._open_fd(name, self.fd), maximum=maximum,
                                    kind_error="linked or special file", size_error=size_error, single_link=single_link)

        def read_file(self, name: str, *, maximum: int, single_link: bool = True) -> bytes:
            with self.open_file(name, maximum=maximum, single_link=single_link) as child:
                return child.read(maximum=maximum)

        def ownership(self) -> Ownership:
            info = os.fstat(self.fd)
            reasons: list[str] = []
            if info.st_mode & stat.S_IWOTH:
                reasons.append("world-writable (o+w)")
            if info.st_mode & stat.S_IWGRP:
                reasons.append("group-writable (g+w)")
            acl_reason = _posix_extended_acl_reason(self.fd)
            if acl_reason:
                reasons.append(acl_reason)
            return Ownership(str(info.st_uid), bool(reasons), "; ".join(reasons))

        def create_file(self, name: str):
            """Create one new file, exclusively; a file of that name must not already exist."""
            _check_name(name)
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=self.fd)
            return os.fdopen(fd, "wb")

        def publish(self, source: str, destination: str) -> None:
            """Give ``source`` the second name ``destination``; fails if ``destination`` exists."""
            _check_name(source)
            _check_name(destination)
            os.link(source, destination, src_dir_fd=self.fd, dst_dir_fd=self.fd, follow_symlinks=False)

        def replace_file(self, source: str, destination: str) -> None:
            """Atomically replace ``destination`` with ``source`` inside this directory."""
            _check_name(source)
            _check_name(destination)
            os.replace(source, destination, src_dir_fd=self.fd, dst_dir_fd=self.fd)

        def remove(self, name: str) -> None:
            _check_name(name)
            os.unlink(name, dir_fd=self.fd)

        def close(self) -> None:
            os.close(self.fd)

else:

    class OpenedFile(_Opened):
        """A regular file held open by handle, never reached through a link."""

        def __init__(self, handle: int, info: _win32.ObjectInfo):
            self.handle = handle
            self.info = info
            self._single_link = True

        @classmethod
        def _take(cls, handle: int, info: _win32.ObjectInfo, final: str, *, maximum: int, kind_error: str,
                  size_error: str, single_link: bool, expected: str) -> OpenedFile:
            """Take ownership of an open handle once it has proved to be an acceptable file.

            ``expected`` is the one path the handle is allowed to have: the directory's true path
            plus the entry's name, or the operator's own path. ``final`` is where the handle says
            its object is, read from the handle before anything else was. A handle found under
            another path that still has a name was reached through a link that appeared after the
            entry was listed, so it is not the object that was asked for.
            """
            try:
                if info.is_link or not info.is_regular_file:
                    raise SafeFsError(kind_error, "link" if info.is_link else "special")
                if _withdrawn(expected, final, info):
                    raise SafeFsError(_WITHDRAWN_FILE, "missing", withdrawn=True)
                if final != expected:
                    raise SafeFsError(kind_error, "escape")
                _check_file(info.size, info.links, maximum, kind_error, size_error, single_link)
                child = cls(handle, info)
                child._single_link = single_link
                return child
            except BaseException:
                _win32.close(handle)
                raise

        @classmethod
        def open(cls, path, *, maximum: int, kind_error: str, size_error: str) -> OpenedFile:
            _refuse_devices(path)
            handle, info, final = _win32.open_object(path, read=True, security=True)
            # A file named by the operator is accepted wherever its own path leads; what must
            # hold is that it is a regular file reached without a link in its last component.
            return cls._take(handle, info, final, maximum=maximum, kind_error=kind_error, size_error=size_error,
                             single_link=True, expected=final)

        def read(self, *, maximum: int) -> bytes:
            if not self.handle:
                raise SafeFsError("file is no longer open", "special")
            _check_file(self.info.size, self.info.links, maximum, "linked or special file",
                        "file byte limit exceeded", self._single_link)
            handle, self.handle = self.handle, 0  # The stream owns the handle from here on.
            data = _win32.read_stream(handle).read(maximum + 1)
            if len(data) > maximum:
                raise SafeFsError("file byte limit exceeded", "limit")
            return data

        def ownership(self) -> Ownership:
            return Ownership(_acl_owner(self.handle), False)

        def close(self) -> None:
            if self.handle:
                _win32.close(self.handle)
                self.handle = 0

    def _close_win_handle(cell: list[int]) -> None:
        if cell and cell[0]:
            handle = cell.pop()
            if handle:
                _win32.close(handle)

    class OpenedDir(_Opened):
        """A verified directory held open and pinned against rename or deletion.

        The directory is opened with ``FILE_LIST_DIRECTORY`` and without ``FILE_SHARE_DELETE``,
        and its handle stays open until ``close()``. While held, Windows refuses any rename or
        removal of this directory or its ancestors, so its verified true path cannot be swapped
        out for another directory underneath subsequent reads, writes, or listings.
        """

        def __init__(self, path: str, identity: tuple[int, int], handle: int):
            self.path = path
            self.location = display_path(path)
            self.identity = identity
            self._handle_cell: list[int] = [handle]
            weakref.finalize(self, _close_win_handle, self._handle_cell)

        def _require_handle(self) -> int:
            if not self._handle_cell or not self._handle_cell[0]:
                raise SafeFsError("directory is no longer open", "unavailable")
            return self._handle_cell[0]

        @classmethod
        def open(cls, path) -> OpenedDir:
            _refuse_devices(path)
            if is_link(path):
                raise SafeFsError("links and special files are not accepted", "link")
            if not (os.path.isdir(path) or os.path.isfile(path)):
                raise SafeFsError("expected a directory", "special")
            handle, info, final = _win32.open_object(path, security=True, pin_dir=True)
            try:
                if info.is_link or not info.is_directory:
                    raise SafeFsError("expected a directory", "link" if info.is_link else "not-a-directory")
                return cls(final, info.identity, handle)
            except BaseException:
                _win32.close(handle)
                raise

        def entries(self) -> Iterator[tuple[str, str]]:
            """Every name in the directory with what it is, as far as each was proved.

            Because this directory's handle is held open without ``FILE_SHARE_DELETE``, the
            directory itself cannot be replaced while listed. Child files still share delete so
            concurrent processes using this directory can operate normally: an entry removed or
            renamed inside this directory while being opened is skipped; anything found outside
            this directory's pinned true path is refused as an escape.
            """
            self._require_handle()
            with os.scandir(self.path) as listing:
                for entry in listing:
                    self._require_handle()
                    expected = _below(self.path, entry.name)
                    try:
                        handle, info, final = _win32.open_object(expected)
                    except FileNotFoundError:
                        continue  # Gone between listing and opening: nothing is reported for it.
                    except OSError as error:
                        raise SafeFsError("an entry could not be examined", "unverifiable") from error
                    _win32.close(handle)
                    if _withdrawn(expected, final, info):
                        continue
                    if final != expected:
                        raise SafeFsError("links and special files are not accepted", "escape")
                    kind = LINK if info.is_link else DIR if info.is_directory else FILE if info.is_regular_file else OTHER
                    yield entry.name, kind

        def open_child_dir(self, name: str, *, spelled: bool = False) -> OpenedDir:
            """Open a direct child directory and keep it pinned until closed.

            ``spelled`` accepts the child under the name the disk gives it rather than the one
            asked for, for a directory the operator named: case and short names are spellings.
            """
            self._require_handle()
            _check_name(name)
            expected = _below(self.path, name)
            try:
                handle, info, final = _win32.open_object(expected, security=True, pin_dir=True)
            except FileNotFoundError as error:
                raise SafeFsError("no such directory", "missing") from error
            try:
                if info.is_link:
                    raise SafeFsError("links and special files are not accepted", "link")
                if not info.is_directory:
                    raise SafeFsError("not a directory", "not-a-directory")
                if _withdrawn(expected, final, info, renamed=not spelled):
                    raise SafeFsError(_WITHDRAWN_DIRECTORY, "missing", withdrawn=True)
                if final != expected and not (spelled and _directly_inside(self.path, final)):
                    raise SafeFsError("links and special files are not accepted", "escape")
                return OpenedDir(final, info.identity, handle)
            except BaseException:
                _win32.close(handle)
                raise

        def open_file(self, name: str, *, maximum: int = ANY_SIZE, size_error: str = "file byte limit exceeded",
                      single_link: bool = True) -> OpenedFile:
            self._require_handle()
            _check_name(name)
            expected = _below(self.path, name)
            try:
                handle, info, final = _win32.open_object(expected, read=True, security=True)
            except FileNotFoundError as error:
                raise SafeFsError("no such file", "missing") from error
            return OpenedFile._take(handle, info, final, maximum=maximum, kind_error="linked or special file",
                                    size_error=size_error, single_link=single_link, expected=expected)

        def read_file(self, name: str, *, maximum: int, single_link: bool = True) -> bytes:
            with self.open_file(name, maximum=maximum, single_link=single_link) as child:
                return child.read(maximum=maximum)

        def ownership(self) -> Ownership:
            return _ownership_from(self._require_handle())

        def create_file(self, name: str) -> object:
            """Create one new file, exclusively; a file of that name must not already exist."""
            self._require_handle()
            _check_name(name)
            # Under the extended path form this names a file in this pinned directory or fails; a
            # device or a link of the same name makes it fail, never opens something else.
            descriptor = os.open(_below(self.path, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY, 0o600)
            try:
                return os.fdopen(descriptor, "wb")
            except BaseException:
                os.close(descriptor)
                raise

        def publish(self, source: str, destination: str) -> None:
            """Give ``source`` the name ``destination``; fails if ``destination`` exists.

            On Windows a rename never replaces an existing file, which is the same exclusive
            claim a hard link makes on POSIX.
            """
            self._require_handle()
            _check_name(source)
            _check_name(destination)
            os.rename(_below(self.path, source), _below(self.path, destination))

        def replace_file(self, source: str, destination: str) -> None:
            """Atomically replace ``destination`` with ``source`` inside this pinned directory."""
            self._require_handle()
            _check_name(source)
            _check_name(destination)
            os.replace(_below(self.path, source), _below(self.path, destination))

        def remove(self, name: str) -> None:
            self._require_handle()
            _check_name(name)
            os.unlink(_below(self.path, name))

        def close(self) -> None:
            _close_win_handle(self._handle_cell)


def _below(parent: str, name: str) -> str:
    """``name`` inside ``parent``, for a true path in the extended-length form. The root of a
    drive already ends in a separator, and every other directory does not."""
    return parent + name if parent.endswith("\\") else parent + "\\" + name


def _directly_inside(parent: str, path: str) -> bool:
    """Whether the true path ``path`` is that of something directly inside ``parent``."""
    return path.startswith(parent if parent.endswith("\\") else parent + "\\")


_WITHDRAWN_FILE = "the file was removed or renamed while it was being opened"
_WITHDRAWN_DIRECTORY = "the directory was removed or renamed while it was being opened"


def _withdrawn(expected: str, final: str, info: _win32.ObjectInfo, *, renamed: bool = True) -> bool:
    """Whether the object opened as ``expected`` no longer has that name.

    A listing never keeps the owner's other processes out of the directory, and this handle
    shares the object with all of them, so it may be removed or renamed at any moment. A removed
    object goes on existing for the handle that is open on it, with no name left at all; one
    renamed inside its own directory is found under its new name there. In both cases the name
    it was listed by is no longer its, and nothing may be reported under that name.

    An object found under any other path still has a name, and one this directory did not give
    it: that is what a link in the way leaves, and it is not this case. ``renamed`` is off where
    another name in this directory is expected of a good object, as for a directory the operator
    named in a spelling the disk does not use.
    """
    return info.links == 0 or (renamed and final != expected and _same_directory(expected, final))


def _same_directory(one: str, other: str) -> bool:
    """Whether two true paths are names of objects directly inside one directory."""
    return one.rsplit("\\", 1)[0] == other.rsplit("\\", 1)[0]


def _acl_owner(handle: int) -> str:
    owner, _ = _win32.security_bytes(handle)
    return parse_sid(owner)


def untrusted_writers(aces: list[Ace], trusted: set[str]) -> tuple[list[str], list[int]]:
    """Which write grants in an access list go to an account or group that is not trusted, and
    which entries could not be read and might be one.

    Trusted are the owner, SYSTEM, the Administrators group, the placeholders that resolve to
    whoever creates or owns the object (which is the owner again), and this logon session. A grant
    to anyone else, and any entry whose type cannot be read, makes the object shared.
    """
    others: list[str] = []
    for ace in aces:
        if not ace.grants_write:
            continue
        if ace.sid is None:
            label = "an unreadable write grant"
        elif ace.sid in trusted:
            continue
        else:
            label = PRINCIPAL_NAMES.get(ace.sid, "another account or group")
        if label not in others:
            others.append(label)
    unreadable = sorted({ace.type for ace in aces if ace.unparsed and not ace.grants_write})
    return others, unreadable


def _ownership_from(handle: int) -> Ownership:
    """Who owns an open object, and whether anyone but its owner may write to it.

    Only the owner, SYSTEM, the Administrators group, the creator placeholders and this exact
    process's own logon session SID are trusted with write access. Any other trustee (including
    another account's logon session) or unreadable entry makes the object shared.
    """
    owner_bytes, acl_bytes = _win32.security_bytes(handle)
    user, _ = _win32.current_user()
    trusted = {user, SYSTEM, ADMINISTRATORS, CREATOR_OWNER, OWNER_RIGHTS}
    logon_sid = _win32.current_logon_sid()
    if logon_sid:
        trusted.add(logon_sid)
    try:
        owner = parse_sid(owner_bytes)
        if acl_bytes is None:
            return Ownership(owner, True, "no access list: everyone has full access")
        aces = parse_acl(acl_bytes)
    except AclError as error:
        return Ownership(owner_bytes.hex(), True, f"security information could not be read: {error}")
    others, unreadable = untrusted_writers(aces, trusted)
    detail = "; ".join([*(f"writable by {other}" for other in others),
                        *(f"entry of unknown type 0x{kind:X}" for kind in unreadable)])
    return Ownership(owner, bool(others or unreadable), detail)


_DEVICE_PREFIXES = ("\\\\?\\GLOBALROOT", "\\\\.\\", "\\??\\")


def _refuse_devices(path) -> None:
    """The device namespaces are never input, whatever a caller assembled."""
    text = os.fspath(path) if not isinstance(path, bytes) else os.fsdecode(path)
    if text.startswith(_DEVICE_PREFIXES):
        raise SafeFsError("a device is not a file", "special")


def open_path(path, *, file_maximum: int, file_kind_error: str, file_size_error: str):
    """Open ``path`` without following a link to it: a verified directory, or a regular file.

    Nothing is opened before its kind is known from the path's own record, so a device or a
    special file is refused without being opened. An open file says nothing about what it holds;
    callers decide by suffix whether it is input they accept.
    """
    if os.name != "nt":
        mode = os.lstat(path).st_mode
        if stat.S_ISDIR(mode):
            return OpenedDir.open(path)
        if not stat.S_ISREG(mode):
            raise SafeFsError(file_kind_error, "link" if stat.S_ISLNK(mode) else "special")
        return OpenedFile.open(path, maximum=file_maximum, kind_error=file_kind_error, size_error=file_size_error)
    info = os.lstat(path)
    if _is_reparse_point(info):
        raise SafeFsError(file_kind_error, "link")
    if stat.S_ISDIR(info.st_mode):
        return OpenedDir.open(path)
    if not stat.S_ISREG(info.st_mode):
        raise SafeFsError(file_kind_error, "special")
    return OpenedFile.open(path, maximum=file_maximum, kind_error=file_kind_error, size_error=file_size_error)


def owned_by_current_account(ownership: Ownership) -> bool:
    """Whether the current account owns an object, as the platform counts ownership.

    On Windows an elevated administrator's objects are owned by the Administrators group rather
    than by the administrator's own account. That group, like SYSTEM, is trusted with ownership
    on the machine.
    """
    if os.name != "nt":
        return ownership.owner == str(os.getuid())
    if ownership.owner in (ADMINISTRATORS, SYSTEM):
        return True
    user, _ = _win32.current_user()
    return ownership.owner == user


def path_identity(path: str | os.PathLike[str]) -> tuple[int, int] | None:
    """Directory/file identity in the exact same tuple representation as ``OpenedDir.identity``."""
    if os.name == "nt":
        return _win32.path_identity(path)
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_dev, info.st_ino


def normalize_lexical(path: str) -> str:
    """A path in a comparable form without touching the file system: no link is resolved and no
    share is contacted. Use it for paths that come from configuration files."""
    return os.path.normcase(os.path.normpath(path))


def display_path(path: str | os.PathLike[str]) -> str:
    """An absolute path in the ordinary form, whatever form it was given in."""
    if os.name != "nt":
        return os.path.abspath(os.fspath(path))
    text = os.path.abspath(os.fspath(path))
    if text.startswith("\\\\?\\UNC\\"):
        return "\\\\" + text[8:]
    if text.startswith("\\\\?\\") and len(text) > 6 and text[5] == ":":
        return text[4:]
    # A volume with no drive letter has no ordinary form; the extended one still names it exactly.
    return text


def is_link(path) -> bool:
    """True for a symbolic link, a junction or any other reparse point at ``path``."""
    try:
        if os.name == "nt":
            return _is_reparse_point(os.lstat(path))
        return os.path.islink(path)
    except FileNotFoundError:
        return False
