"""Bounded, read-only directory and ZIP readers. Archives are never extracted."""

import io
import os
import stat
import struct
import unicodedata
import zipfile
from collections.abc import Iterator
from pathlib import Path

from probebox._safefs import DIR, FILE, OpenedDir, SafeFsError, open_path

MAX_ENTRIES = 256
MAX_FILE = 128 * 1024
MAX_TOTAL = 2 * 1024 * 1024
MAX_ARCHIVE = 4 * 1024 * 1024


def _check_path(name: str) -> None:
    parts = name.split("/")
    if (len(name) > 512 or len(parts) > 12 or any(part in {"", ".", ".."} for part in parts)
            or "\\" in name or ":" in name or any(unicodedata.category(char) in {"Cc", "Cs"} for char in name)):
        raise ValueError("unsafe artifact path")


def _private(name: str) -> bool:
    return any(part.startswith(".") for part in name.split("/"))


def _directory(directory: OpenedDir, prefix: str = "", *,
               exclude: tuple[int, int] | None = None) -> Iterator[tuple[str, bytes | None]]:
    """Everything below a directory that is open and verified, and stays so throughout: the
    caller's handle is what every child is opened through. When ``exclude`` is given (e.g. HOME
    under ``--no-home``), matching directories are refused before enumerating or reading them."""
    if exclude is not None and directory.identity == exclude:
        raise SafeFsError("home directory withheld", "home-withheld")
    for entry_name, kind in directory.entries():
        name = prefix + entry_name
        _check_path(name)
        if kind not in (FILE, DIR):
            raise ValueError("links and special files are not accepted")
        if _private(name):
            yield name, None
            continue
        if kind == DIR:
            try:
                with directory.open_child_dir(entry_name) as child:
                    if exclude is not None and child.identity == exclude:
                        raise SafeFsError("home directory withheld", "home-withheld")
                    yield name + "/", None
                    yield from _directory(child, name + "/", exclude=exclude)
            except SafeFsError as error:
                if error.reason == "home-withheld":
                    raise
                # A link, an entry that is not a directory, or one that could not be examined.
                raise ValueError("links and special files are not accepted") from error
        else:
            try:
                yield name, directory.read_file(entry_name, maximum=MAX_FILE)
            except SafeFsError as error:
                if error.reason == "missing":
                    continue  # Gone between listing and reading: it contributes nothing.
                raise


def _archive(bundle: zipfile.ZipFile) -> Iterator[tuple[str, bytes | None]]:
    seen: set[str] = set()
    directories: set[str] = set()
    files: set[str] = set()
    for item in bundle.infolist():
        name = item.orig_filename.removesuffix("/")
        _check_path(name)
        key = unicodedata.normalize("NFC", name).casefold()
        parents = {key[:index] for index, char in enumerate(key) if char == "/"}
        mode = stat.S_IFMT(item.external_attr >> 16)
        if (key in seen or parents & files or (key in directories and not item.is_dir())
                or mode not in {0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG}):
            raise ValueError("ambiguous or non-regular ZIP entry")
        if item.flag_bits & 1 or item.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
            raise ValueError("unsupported ZIP encoding")
        seen.add(key)
        directories.update(parents)
        (directories if item.is_dir() else files).add(key)
        if item.file_size > MAX_FILE:
            raise ValueError("file byte limit exceeded")
        if _private(name) or item.is_dir():
            yield item.filename, None
            continue
        with bundle.open(item) as stream:
            yield name, stream.read(MAX_FILE + 1)


def _bounded(entries: Iterator[tuple[str, bytes | None]]) -> Iterator[tuple[str, bytes | None]]:
    total = 0
    for count, (name, content) in enumerate(entries, 1):
        if count > MAX_ENTRIES:
            raise ValueError("entry limit exceeded")
        if content is not None:
            total += len(content)
            if len(content) > MAX_FILE or total > MAX_TOTAL:
                raise ValueError("expanded byte limit exceeded")
        yield name, content


def _preflight_zip(data: bytes) -> None:
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if end < 0 or len(data) - end < 22:
        raise ValueError("invalid ZIP footer")
    disk, central_disk, local_count, count, size, start, comment = struct.unpack_from("<4H2IH", data, end + 4)
    if (disk or central_disk or local_count != count or count > MAX_ENTRIES or start + size != end
            or end + 22 + comment != len(data) or data[max(0, end - 20):end - 16] == b"PK\x06\x07"):
        raise ValueError("unsupported or oversized ZIP index")
    cursor = start
    for _ in range(count):
        if cursor + 46 > end or data[cursor:cursor + 4] != b"PK\x01\x02":
            raise ValueError("invalid ZIP index")
        cursor += 46 + sum(struct.unpack_from("<3H", data, cursor + 28))
    if cursor != end:
        raise ValueError("ZIP index count mismatch")


def read_directory(directory: OpenedDir, *,
                   exclude: tuple[int, int] | None = None) -> Iterator[tuple[str, bytes | None]]:
    """Yield ``(relative name, content)`` for a Skill in a directory that is already open.

    The directory must stay open, and be the verified object the caller means, until the
    generator is exhausted: every entry is opened through it.
    """
    yield from _bounded(_directory(directory, exclude=exclude))


def read_artifact(path: Path) -> Iterator[tuple[str, bytes | None]]:
    """Yield ``(relative name, content)`` for a Skill directory or ZIP; ``None`` marks a name only.

    Every object is opened without following a link and checked through the handle before any of
    its content is read, so a link, a hard link or a special file is refused on every platform.
    Nothing is opened before its kind is known from the path's own record.
    """
    if not (stat.S_ISDIR(os.lstat(path).st_mode) or path.suffix.lower() == ".zip"):
        raise ValueError("expected a directory or regular ZIP file")
    opened = open_path(path, file_maximum=MAX_ARCHIVE, file_kind_error="expected a directory or regular ZIP file",
                       file_size_error="unsafe or oversized ZIP")
    if isinstance(opened, OpenedDir):
        with opened as directory:
            yield from read_directory(directory)
        return
    with opened as source:
        data = source.read(maximum=MAX_ARCHIVE)
    if len(data) > MAX_ARCHIVE:
        raise ValueError("archive byte limit exceeded")
    _preflight_zip(data)
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        yield from _bounded(_archive(bundle))
