"""Bounded, read-only directory and ZIP readers. Archives are never extracted."""

import io
import stat
import struct
import unicodedata
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from probebox._safefs import (
    DIR,
    FILE,
    SafeFsError,
    child_path,
    directory_entries,
    path_identity,
    plain_stat,
    read_bounded,
)

MAX_ENTRIES = 256
MAX_FILE = 128 * 1024
MANIFEST = "SKILL.md"
MAX_TOTAL = 2 * 1024 * 1024
MAX_ARCHIVE = 4 * 1024 * 1024
# Directories a Skill does not mean to carry: build and environment output, never instructions. A
# dot name outside these is read like any other file, so a hidden script cannot pass unexamined.
_BUILD_DIRS = frozenset({
    ".git", ".hg", ".svn", "__pycache__", ".venv", "venv", "node_modules",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
})


@dataclass(frozen=True)
class Omitted:
    """A companion file left unread, with the fixed reason its coverage records."""

    reason: str


Entry = tuple[str, bytes | Omitted | None]


def _check_path(name: str) -> None:
    parts = name.split("/")
    if (len(name) > 512 or len(parts) > 12 or any(part in {"", ".", ".."} for part in parts)
            or "\\" in name or ":" in name or any(unicodedata.category(char) in {"Cc", "Cs"} for char in name)):
        raise ValueError("unsafe artifact path")


def _build(name: str) -> bool:
    return any(part in _BUILD_DIRS for part in name.split("/"))


def _directory(directory: Path, prefix: str = "", *,
               exclude: tuple[int, int] | None = None) -> Iterator[Entry]:
    """Enumerate plain files below a verified directory, excluding HOME when requested."""
    if exclude is not None and path_identity(directory) == exclude:
        raise SafeFsError("home directory withheld", "home-withheld")
    for entry_name, kind in directory_entries(directory):
        if entry_name in _BUILD_DIRS:
            continue
        name = prefix + entry_name
        _check_path(name)
        if kind not in (FILE, DIR):
            raise ValueError("links and special files are not accepted")
        if kind == DIR:
            yield name + "/", None
            yield from _directory(child_path(directory, entry_name), name + "/", exclude=exclude)
        else:
            try:
                yield name, read_bounded(child_path(directory, entry_name), MAX_FILE, check_parents=False)
            except SafeFsError as error:
                if error.reason == "missing":
                    continue  # Gone between listing and reading: it contributes nothing.
                if error.reason == "limit" and name != MANIFEST:
                    yield name, Omitted("too-large")
                    continue
                raise


def _archive(bundle: zipfile.ZipFile) -> Iterator[Entry]:
    seen: set[str] = set()
    directories: set[str] = set()
    files: set[str] = set()
    for item in bundle.infolist():
        name = item.orig_filename.removesuffix("/")
        _check_path(name)
        if _build(name):
            continue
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
            if name == MANIFEST:
                raise ValueError("file byte limit exceeded")
            yield name, Omitted("too-large")
            continue
        if item.is_dir():
            yield item.filename, None
            continue
        with bundle.open(item) as stream:
            yield name, stream.read(MAX_FILE + 1)


def _bounded(entries: Iterator[Entry]) -> Iterator[Entry]:
    total = 0
    for count, (name, content) in enumerate(entries, 1):
        if count > MAX_ENTRIES:
            raise ValueError("entry limit exceeded")
        if isinstance(content, bytes):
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


def read_directory(directory: Path, *,
                   exclude: tuple[int, int] | None = None) -> Iterator[Entry]:
    """Yield ``(relative name, content)`` for a Skill in a verified directory."""
    yield from _bounded(_directory(directory, exclude=exclude))


def read_artifact(path: Path) -> Iterator[Entry]:
    """Yield ``(relative name, content)`` for a Skill directory, its ``SKILL.md`` file, or a ZIP."""
    info = plain_stat(path, check_parents=False)
    if stat.S_ISDIR(info.st_mode):
        yield from read_directory(path.resolve())
        return
    if path.name.casefold() == "skill.md":
        # The manifest on its own is one Skill of one file: read it as the artifact root it names.
        yield MANIFEST, read_bounded(path, MAX_FILE, check_parents=False)
        return
    if path.suffix.lower() != ".zip":
        raise ValueError("expected a Skill directory, a SKILL.md file or a regular ZIP file")
    data = read_bounded(path, MAX_ARCHIVE, check_parents=False)
    _preflight_zip(data)
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        yield from _bounded(_archive(bundle))
