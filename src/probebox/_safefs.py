"""Path checks and bounded, atomic file I/O."""

from __future__ import annotations

import os
import stat
import tempfile
from collections.abc import Iterator
from contextlib import suppress
from pathlib import Path, PureWindowsPath

DIR, FILE, LINK = "directory", "file", "link"
_is_reserved = getattr(os.path, "isreserved", None)


class SafeFsError(ValueError):
    def __init__(self, message: str, reason: str):
        super().__init__(message)
        self.reason = reason


def _is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0))


def is_link(path: Path | str) -> bool:
    try:
        return _is_link(os.lstat(path))
    except (FileNotFoundError, NotADirectoryError):
        return False


def plain_stat(path: Path, *, check_parents: bool = True) -> os.stat_result:
    """Check a path without traversing symbolic links or junctions."""
    if os.name == "nt" and str(path).upper().startswith(("\\\\.\\", "\\??\\", "\\\\?\\GLOBALROOT")):
        raise SafeFsError("a device is not a file", "special")
    if check_parents:
        for parent in reversed(path.absolute().parents):
            if is_link(parent):
                raise SafeFsError("a parent is a link", "link")
    try:
        info = path.lstat()
    except FileNotFoundError as error:
        raise SafeFsError("path is missing", "missing") from error
    except NotADirectoryError as error:
        raise SafeFsError("a parent is not a directory", "not-a-directory") from error
    if _is_link(info):
        raise SafeFsError("path is a link", "link")
    return info


def child_path(directory: Path, name: str) -> Path:
    """Check and join a single filename below a validated directory."""
    if name in ("", ".", "..") or any(char in name for char in "/\\\0"):
        raise SafeFsError("unsafe filename", "unsafe-path")
    if os.name == "nt":
        reserved = _is_reserved(name) if _is_reserved else PureWindowsPath(name).is_reserved()
        if reserved or ":" in name or name.endswith((" ", ".")):
            raise SafeFsError("unsafe filename that Windows would not keep as written", "unsafe-path")
    child = directory / name
    if is_link(child):
        raise SafeFsError("path is a link", "link")
    if not child.resolve().is_relative_to(directory.resolve()):
        raise SafeFsError("path escapes its directory", "escape")
    return child


def directory_entries(directory: Path) -> Iterator[tuple[str, str]]:
    with os.scandir(directory) as entries:
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if _is_link(info):
                kind = LINK
            elif stat.S_ISDIR(info.st_mode):
                kind = DIR
            elif stat.S_ISREG(info.st_mode):
                kind = FILE
            else:
                kind = "special"
            yield entry.name, kind


def read_bounded(path: Path, maximum: int, *, check_parents: bool = True) -> bytes:
    info = plain_stat(path, check_parents=check_parents)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise SafeFsError("expected a regular, unlinked file", "special")
    if info.st_size > maximum:
        raise SafeFsError("file byte limit exceeded", "limit")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise SafeFsError("file byte limit exceeded", "limit")
    return data


def atomic_write(path: Path, text: str) -> None:
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.replace(name, path)
    finally:
        with suppress(OSError):
            os.unlink(name)


def path_identity(path: Path | str) -> tuple[int, int] | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_dev, info.st_ino


def normalize_lexical(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def display_path(path: str | os.PathLike[str]) -> str:
    text = os.path.abspath(path)
    if os.name == "nt":
        if text.startswith("\\\\?\\UNC\\"):
            return "\\\\" + text[8:]
        if text.startswith("\\\\?\\") and len(text) > 6 and text[5] == ":":
            return text[4:]
    return text
