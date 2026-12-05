"""How discovery reaches a location, and what the report says about one.

The locations themselves are in ``catalog``. Discovery uses fixed relative locations below
verified roots, without following links, and reports every location it looked at: whether it
was found, why it was not read, or why it was not looked for at all.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from probebox._safefs import (
    DIR,
    FILE,
    LINK,
    SafeFsError,
    child_path,
    directory_entries,
    normalize_lexical,
    path_identity,
    plain_stat,
    read_bounded,
)
from probebox.discover import sanitize
from probebox.discover.catalog import Source

MAX_SKILLS_PER_ROOT = 300
MAX_DIRECTORIES_PER_ROOT = 2000
MAX_DIRECTORY_ENTRIES = 500
MAX_FILES_PER_DIRECTORY = 200
_SKIPPED_DIRECTORIES = {"node_modules", "__pycache__", ".git"}


class Rejected(Exception):
    """A location could not be reached as expected. The reason is a fixed word, never a message."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def record(source: Source, root: Root, status: str, reason: str = "", assets: int = 0) -> dict[str, Any]:
    """What the report says about one location: who keeps what there, whether it was read, and how
    many assets were taken from it. ``status`` is one of ``found``, ``absent``, ``skipped``,
    ``rejected``, ``invalid`` and ``unreadable``; ``reason`` is a fixed word or empty."""
    return {"client": source.client, "kind": source.kind, "scope": source.scope, "root": root.label,
            "path": sanitize.label_path(root.label, *source.parts), "status": status, "reason": reason,
            "assets": assets}


@dataclass(frozen=True)
class Root:
    """A search root.

    ``label`` is what the report calls the root, ``path`` preserves the operator's spelling and
    ``identity`` supports root deduplication.
    """

    label: str
    path: str
    scope: str
    identity: tuple[int, int] | None = None
    problem: str | None = None
    exclude: tuple[int, int] | None = None  # An identity (e.g. HOME under --no-home) never to enter.
    base: str = ""  # System root key matching ``Source.base``.
    given: str = ""  # The path of a root given with --root, as it was given. Any other root keeps its path out of the report.

    @property
    def key(self) -> str:
        """The path in the form paths are compared in, without touching the file system."""
        return normalize_lexical(self.path)


def shown_root(path: str) -> str:
    """A directory the operator named, as the report calls it: the path as it was written, with each
    name in it as a report shows a name. A finding under the root is written this way here, and read
    back this way from a report used as a baseline. The path is read in the form it is written,
    ``C:\\`` and ``\\\\server\\share\\`` as Windows writes them and the rest as POSIX writes it, so
    that a report is read the same way wherever it is converted."""
    windows = PureWindowsPath(path)
    if windows.drive and (len(windows.drive) == 2 or "\\" in path):  # A drive letter, or a share as Windows writes it.
        return windows.anchor + "\\".join(sanitize.component(part) for part in windows.parts[1:])
    posix = PurePosixPath(path)
    return posix.anchor + "/".join(sanitize.component(part) for part in posix.parts[1:])


def inside(path: str, parent: str) -> bool:
    """Whether ``path`` is ``parent`` or below it, as written. Text only: nothing is resolved."""
    left, right = normalize_lexical(path), normalize_lexical(parent)
    return left == right or left.startswith(right.rstrip(os.sep) + os.sep)


def split_path(path: str) -> tuple[str, tuple[str, ...]]:
    """Split a plain absolute path for the root checks and link diagnostic."""
    parsed = Path(path)
    if not parsed.is_absolute() or any(part in (".", "..") or "\\" in part for part in parsed.parts[1:]):
        raise ValueError("a root is given as a plain absolute path")
    return parsed.anchor, parsed.parts[1:]


def _reason(error: SafeFsError) -> str:
    """Why a location could not be reached, as a fixed word."""
    if error.reason in ("missing", "link", "not-a-directory", "escape"):
        return {"missing": "absent", "escape": "replaced"}.get(error.reason, error.reason)
    return "unsafe-or-invalid"


def _directory(path: Path, exclude: tuple[int, int] | None) -> tuple[int, int]:
    info = plain_stat(path, check_parents=False)
    if not stat.S_ISDIR(info.st_mode):
        raise Rejected("not-a-directory")
    identity = (info.st_dev, info.st_ino)
    if exclude is not None and identity == exclude:
        raise Rejected("home-withheld")
    return identity


def open_root(root: Root) -> tuple[Path, tuple[int, int]]:
    """Verify each root component before inspecting any of its children."""
    if root.problem:
        raise Rejected(root.problem)
    try:
        anchor, components = split_path(root.path)
    except ValueError as error:
        raise Rejected("unsafe-path") from error
    try:
        path = Path(anchor)
        identity = _directory(path, root.exclude)
        for component in components:
            path /= component
            identity = _directory(path, root.exclude)
    except SafeFsError as error:
        raise Rejected(_reason(error)) from error
    except OSError as error:
        raise Rejected(sanitize.failure_class(error)) from error
    if root.identity is not None and root.identity != identity:
        raise Rejected("replaced")
    return path, identity


def locate(root: Root) -> Root:
    _, identity = open_root(root)
    return replace(root, identity=identity)


def withered(root: Root, reason: str) -> Root:
    return replace(root, problem=reason)


def open_directory(root: Root, parts: Sequence[str]) -> Path:
    directory, _ = open_root(root)
    try:
        for part in parts:
            directory = child_path(directory, part)
            _directory(directory, root.exclude)
    except SafeFsError as error:
        raise Rejected(_reason(error)) from error
    except OSError as error:
        raise Rejected(sanitize.failure_class(error)) from error
    return directory


def read_config(root: Root, parts: Sequence[str], maximum: int = sanitize.MAX_CONFIG_BYTES) -> bytes:
    directory = open_directory(root, parts[:-1])
    try:
        return read_bounded(child_path(directory, parts[-1]), maximum, check_parents=False)
    except SafeFsError as error:
        raise Rejected(file_reason(error)) from None


def file_reason(error: SafeFsError) -> str:
    """Why a file could not be read, as a fixed word. A file that is too large, or not a plain, unlinked
    regular file, has a word of its own; anything else is why its path could not be followed. Whoever
    reads a location reports the same file the same way."""
    if error.reason == "limit":
        return "too-large"
    if error.reason == "special":
        return "linked-or-special-file"
    return _reason(error)


def bounded_entries(directory: Path, limit: int) -> Iterator[tuple[str, str]]:
    """At most ``limit`` + 1 entries: one more than the limit, so that the caller can tell."""
    for count, entry in enumerate(directory_entries(directory)):
        if count > limit:
            return
        yield entry


def list_files(directory: Path, suffix: str, limit: int = MAX_FILES_PER_DIRECTORY
                ) -> tuple[list[str], bool]:
    """Names of files ending in ``suffix`` directly in a directory, and whether that is all of
    them. Stops at either the matched-file limit or the raw directory-entry budget, and reports
    truncation in both cases so unexamined entries cannot silently pass a gate."""
    names: list[str] = []
    raw_truncated = False
    for count, (name, _kind) in enumerate(bounded_entries(directory, MAX_DIRECTORY_ENTRIES)):
        if count == MAX_DIRECTORY_ENTRIES:
            raw_truncated = True
            break
        if name.endswith(suffix):
            names.append(name)
            if len(names) > limit:
                break
    return sorted(names[:limit]), raw_truncated or len(names) > limit


@dataclass
class SkillSearch:
    """What a search below one Skills directory found."""

    found: int = 0  # Skills visited.
    rejected: list[tuple[str, str]] = field(default_factory=list)  # (relative path, reason)
    truncated: bool = False
    root: str = ""  # Why the Skills directory itself could not be opened, when it could not.


def find_skills(root: Root, parts: Sequence[str], depth: int,
                visit: Callable[[str, Path], None]) -> SkillSearch:
    """Find the Skills below one Skills root and visit each where it is found.

    A directory holding ``SKILL.md`` is a Skill and is not descended into: Skills may carry
    sample Skills of their own under tests or examples. The search is bounded in depth, in the
    number of directories visited and in the number of Skills reported.

    ``visit`` receives each Skill's relative path and verified directory.
    """
    found = SkillSearch()
    state = _Search(found, [MAX_DIRECTORIES_PER_ROOT], root.exclude)
    try:
        _search(open_directory(root, parts), "", 0, depth, state, visit)
    except Rejected as error:
        found.root = error.reason
    except SafeFsError as error:
        found.root = _reason(error)
    except OSError as error:
        found.root = sanitize.failure_class(error)
    return found


@dataclass
class _Search:
    result: SkillSearch
    budget: list[int]
    exclude: tuple[int, int] | None = None


def _search(directory: Path, relative: str, level: int, depth: int, state: _Search,
            visit: Callable[[str, Path], None]) -> None:
    """``level`` is 0 at the Skills directory itself and counts one per directory below it."""
    found = state.result
    if state.exclude is not None and path_identity(directory) == state.exclude:
        if relative:
            found.rejected.append((relative.rstrip("/"), "home-withheld"))
        else:
            found.root = "home-withheld"
        return
    if found.found >= MAX_SKILLS_PER_ROOT or state.budget[0] <= 0:
        found.truncated = True
        return
    state.budget[0] -= 1
    manifest = None
    below: list[str] = []
    for count, (name, kind) in enumerate(bounded_entries(directory, MAX_DIRECTORY_ENTRIES)):
        if count == MAX_DIRECTORY_ENTRIES:
            found.truncated = True  # More entries than are examined; the directory is too large.
            break
        if name == "SKILL.md":
            manifest = kind
        elif kind == LINK:
            if not name.startswith("."):
                found.rejected.append((relative + name, "link"))
        elif kind == DIR and not name.startswith(".") and name not in _SKIPPED_DIRECTORIES:
            below.append(name)
    if manifest == LINK:
        found.rejected.append((relative + "SKILL.md", "link"))
        return
    if manifest == FILE:
        found.found += 1
        visit(relative.rstrip("/"), directory)
        return
    if level >= depth:
        return
    for name in sorted(below):
        if found.found >= MAX_SKILLS_PER_ROOT or state.budget[0] <= 0:
            found.truncated = True
            return
        try:
            _search(child_path(directory, name), relative + name + "/", level + 1, depth, state, visit)
        except SafeFsError as error:
            found.rejected.append((relative + name, _reason(error)))
        except OSError as error:
            found.rejected.append((relative + name, sanitize.failure_class(error)))
