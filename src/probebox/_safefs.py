"""Bounded access to local files that never follows a link and reads through verified handles.

Nothing is concluded from a path alone. A file is read only from a handle that is itself a
regular file, reached without traversing a symbolic link, a junction or any other reparse
point, so an entry swapped between listing and reading cannot redirect the read. Untrusted
input must also have a single name: a hard link is refused. POSIX opens each component with
``O_NOFOLLOW`` relative to its parent; Windows opens with ``FILE_FLAG_OPEN_REPARSE_POINT`` and
checks the handle's attributes and true path.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from typing import NamedTuple

if os.name == "nt":
    from probebox import _win32

FILE = "file"
DIR = "dir"
LINK = "link"
OTHER = "other"
_ANY_SIZE = 2**63 - 1


class SafeFsError(ValueError):
    """An object was refused before any of its content was read."""


class Ownership(NamedTuple):
    """Who owns an object, and whether accounts other than the owner may write to it."""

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


def _check_file(regular: bool, size: int, links: int, maximum: int, kind_error: str, size_error: str,
                single_link: bool) -> None:
    """A handle is accepted only as a regular file within the byte limit and, by default, with
    one name. ``single_link`` is dropped only for a file that another name cannot make less
    trustworthy, such as one published under a second name for a moment."""
    if not regular or (single_link and links != 1):
        raise SafeFsError(kind_error)
    if size > maximum:
        raise SafeFsError(size_error)


class _Opened:
    def __enter__(self):
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


if os.name != "nt":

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
                _check_file(stat.S_ISREG(info.st_mode), info.st_size, info.st_nlink, maximum,
                            kind_error, size_error, single_link)
                child = cls(fd)
                child._single_link = single_link
                return child
            except BaseException:
                os.close(fd)
                raise

        @classmethod
        def open(cls, path, *, maximum: int, kind_error: str, size_error: str) -> OpenedFile:
            if not hasattr(os, "O_NOFOLLOW"):
                raise SafeFsError("safe filesystem reader unavailable on this platform")
            return cls._take(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK),
                             maximum=maximum, kind_error=kind_error, size_error=size_error, single_link=True)

        def read(self, *, maximum: int) -> bytes:
            info = os.fstat(self.fd)
            _check_file(stat.S_ISREG(info.st_mode), info.st_size, info.st_nlink, maximum,
                        "linked or special file", "file byte limit exceeded", self._single_link)
            if self._stream is None:
                self._stream = os.fdopen(self.fd, "rb")
            return self._stream.read(maximum + 1)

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

        def __init__(self, fd: int):
            self.fd = fd

        @classmethod
        def open(cls, path) -> OpenedDir:
            if not hasattr(os, "O_NOFOLLOW") or os.scandir not in os.supports_fd:
                raise SafeFsError("safe filesystem reader unavailable on this platform")
            return cls(os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))

        def entries(self) -> Iterator[tuple[str, str]]:
            with os.scandir(self.fd) as listing:
                for entry in listing:
                    yield entry.name, _kind_from_mode(entry.stat(follow_symlinks=False).st_mode)

        def _child(self, name: str, *, maximum: int = _ANY_SIZE, size_error: str = "file byte limit exceeded",
                   single_link: bool = True) -> OpenedFile:
            return OpenedFile._take(
                os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd),
                maximum=maximum, kind_error="linked or special file", size_error=size_error, single_link=single_link)

        def read_file(self, name: str, *, maximum: int, single_link: bool = True) -> bytes:
            with self._child(name, maximum=maximum, single_link=single_link) as child:
                return child.read(maximum=maximum)

        def child_dir(self, name: str) -> OpenedDir:
            return OpenedDir(os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self.fd))

        def ownership(self) -> Ownership:
            info = os.fstat(self.fd)
            return Ownership(str(info.st_uid), bool(info.st_mode & stat.S_IWOTH))

        def file_ownership(self, name: str) -> Ownership:
            with self._child(name, single_link=False) as child:
                return child.ownership()

        def close(self) -> None:
            os.close(self.fd)

else:

    def _same_path(left: str, right: str) -> bool:
        return left.casefold() == right.casefold()

    class OpenedFile(_Opened):
        """A regular file held open by handle, never reached through a link."""

        def __init__(self, handle: int, info: _win32.ObjectInfo):
            self.handle = handle
            self.info = info
            self._single_link = True

        @classmethod
        def _take(cls, handle: int, info: _win32.ObjectInfo, *, maximum: int, kind_error: str, size_error: str,
                  single_link: bool, expected: str | None = None) -> OpenedFile:
            """Take ownership of an open handle once it has proved to be an acceptable file."""
            try:
                if info.is_link or not info.is_regular_file:
                    raise SafeFsError(kind_error)
                # A handle whose true path is not the requested one was reached through a link
                # that appeared after the entry was listed.
                if expected is not None and not _same_path(_win32.final_path(handle), expected):
                    raise SafeFsError(kind_error)
                _check_file(True, info.size, info.links, maximum, kind_error, size_error, single_link)
                child = cls(handle, info)
                child._single_link = single_link
                return child
            except BaseException:
                _win32.close(handle)
                raise

        @classmethod
        def open(cls, path, *, maximum: int, kind_error: str, size_error: str) -> OpenedFile:
            handle, info, _ = _win32.open_object(path, read=True, security=True)
            return cls._take(handle, info, maximum=maximum, kind_error=kind_error, size_error=size_error,
                             single_link=True)

        def read(self, *, maximum: int) -> bytes:
            if not self.handle:
                raise SafeFsError("file is no longer open")
            _check_file(True, self.info.size, self.info.links, maximum, "linked or special file",
                        "file byte limit exceeded", self._single_link)
            handle, self.handle = self.handle, 0  # The stream owns the handle from here on.
            return _win32.read_stream(handle).read(maximum + 1)

        def ownership(self) -> Ownership:
            owner, writers = _win32.security(self.handle)
            return Ownership(owner, bool(writers), ", ".join(writers))

        def close(self) -> None:
            if self.handle:
                _win32.close(self.handle)
                self.handle = 0

    class OpenedDir(_Opened):
        """A verified directory; children are opened by its true path plus their own name."""

        def __init__(self, path: str):
            self.path = path

        @classmethod
        def open(cls, path) -> OpenedDir:
            handle, info, final = _win32.open_object(path, security=True)
            try:
                if info.is_link or not info.is_directory:
                    raise SafeFsError("expected a directory")
                return cls(final)
            finally:
                _win32.close(handle)

        def entries(self) -> Iterator[tuple[str, str]]:
            with os.scandir(self.path) as listing:
                for entry in listing:
                    info = entry.stat(follow_symlinks=False)
                    yield entry.name, LINK if _is_reparse_point(info) else _kind_from_mode(info.st_mode)

        def _child(self, name: str, *, maximum: int = _ANY_SIZE, size_error: str = "file byte limit exceeded",
                   single_link: bool = True) -> OpenedFile:
            # The parent's true path plus the entry name names exactly one object.
            expected = self.path + "\\" + name
            handle, info, _ = _win32.open_object(expected, read=True, security=True)
            return OpenedFile._take(handle, info, maximum=maximum, kind_error="linked or special file",
                                    size_error=size_error, single_link=single_link, expected=expected)

        def read_file(self, name: str, *, maximum: int, single_link: bool = True) -> bytes:
            with self._child(name, maximum=maximum, single_link=single_link) as child:
                return child.read(maximum=maximum)

        def child_dir(self, name: str) -> OpenedDir:
            expected = self.path + "\\" + name
            handle, info, final = _win32.open_object(expected, security=True)
            try:
                if info.is_link or not info.is_directory or not _same_path(final, expected):
                    raise SafeFsError("links and special files are not accepted")
                return OpenedDir(final)
            finally:
                _win32.close(handle)

        def ownership(self) -> Ownership:
            handle, _, _ = _win32.open_object(self.path, security=True)
            try:
                owner, writers = _win32.security(handle)
            finally:
                _win32.close(handle)
            return Ownership(owner, bool(writers), ", ".join(writers))

        def file_ownership(self, name: str) -> Ownership:
            with self._child(name, single_link=False) as child:
                return child.ownership()

        def close(self) -> None:
            return None


def open_path(path, *, file_maximum: int, file_kind_error: str, file_size_error: str):
    """Open ``path`` without following a link to it: a verified directory, or a regular file.

    An open file says nothing about what it holds; callers decide by suffix whether it is input
    they accept.
    """
    if os.name != "nt":
        if stat.S_ISDIR(os.lstat(path).st_mode):
            return OpenedDir.open(path)
        return OpenedFile.open(path, maximum=file_maximum, kind_error=file_kind_error, size_error=file_size_error)
    handle, info, final = _win32.open_object(path, read=True, security=True)
    if info.is_link or info.is_directory:
        _win32.close(handle)
        if info.is_link:
            raise SafeFsError(file_kind_error)
        return OpenedDir(final)
    return OpenedFile._take(handle, info, maximum=file_maximum, kind_error=file_kind_error,
                            size_error=file_size_error, single_link=True)


def owned_by_current_account(ownership: Ownership) -> bool:
    """Whether the current account owns an object, as the platform counts ownership.

    On Windows an elevated administrator's objects are owned by the Administrators group rather
    than by the administrator's own account, so that owner is accepted only while elevated.
    """
    if os.name != "nt":
        return ownership.owner == str(os.getuid())
    user, elevated = _win32.current_user()
    return ownership.owner == user or (elevated and ownership.owner == _win32.ADMINISTRATORS)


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
