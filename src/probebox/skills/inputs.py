"""Bounded, read-only directory and ZIP readers. Archives are never extracted."""

import io
import os
import stat
import struct
import unicodedata
import zipfile
from collections.abc import Iterator
from pathlib import Path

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


def _directory(root: int, prefix: str = "") -> Iterator[tuple[str, bytes | None]]:
    with os.scandir(root) as entries:
        for entry in entries:
            name = prefix + entry.name
            _check_path(name)
            mode = entry.stat(follow_symlinks=False).st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise ValueError("links and special files are not accepted")
            if _private(name):
                yield name, None
                continue
            if stat.S_ISDIR(mode):
                yield name + "/", None
                child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
                try:
                    yield from _directory(child, name + "/")
                finally:
                    os.close(child)
            else:
                with os.fdopen(os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root), "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError("linked or special file")
                    if info.st_size > MAX_FILE:
                        raise ValueError("file byte limit exceeded")
                    yield name, stream.read(MAX_FILE + 1)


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


def read_artifact(path: Path) -> Iterator[tuple[str, bytes | None]]:
    if not hasattr(os, "O_NOFOLLOW") or os.scandir not in os.supports_fd:
        raise ValueError("safe filesystem reader unavailable on this platform")
    mode = path.lstat().st_mode
    if stat.S_ISDIR(mode):
        root = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            yield from _bounded(_directory(root))
        finally:
            os.close(root)
    elif stat.S_ISREG(mode) and path.suffix.lower() == ".zip":
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_ARCHIVE:
                raise ValueError("unsafe or oversized ZIP")
            data = stream.read(MAX_ARCHIVE + 1)
        if len(data) > MAX_ARCHIVE:
            raise ValueError("archive byte limit exceeded")
        _preflight_zip(data)
        with zipfile.ZipFile(io.BytesIO(data)) as bundle:
            yield from _bounded(_archive(bundle))
    else:
        raise ValueError("expected a directory or regular ZIP file")
