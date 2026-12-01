"""Where agents keep their configuration, Skills and rules, and how discovery may reach them.

The table lists well-known default locations only. No environment variable that moves a
client's configuration elsewhere is honoured (``CODEX_HOME``, ``CLAUDE_CONFIG_DIR``,
``XDG_CONFIG_HOME`` and the like), because an alternate root is another way back into HOME,
which ``--no-home`` exists to close.

A root is reached by walking to it: from the top of its file system, one component at a time,
each opened relative to the one before it without following a link. A link anywhere on the way,
in the root's own path as much as below it, is refused rather than followed, and every directory
on the way is kept open for as long as anything is read below it. Nothing is concluded from a
path, and no path is ever resolved through the file system to find out where it leads: a path
that comes from a configuration file is compared as text with the roots that were opened, and
nothing else.
"""

from __future__ import annotations

import contextlib
import os
import re
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from probebox._safefs import DIR, FILE, LINK, OpenedDir, SafeFsError, normalize_lexical, open_path
from probebox.discover import sanitize

HOME_LABEL = "$HOME"
CWD_LABEL = "$CWD"
USER = "user"
PROJECT = "project"
MAX_SKILLS_PER_ROOT = 300
MAX_DIRECTORIES_PER_ROOT = 2000
MAX_DIRECTORY_ENTRIES = 500
MAX_FILES_PER_DIRECTORY = 200
_SKIPPED_DIRECTORIES = {"node_modules", "__pycache__", ".git"}
_OPEN_ROOT = {"file_maximum": 0, "file_kind_error": "not a directory", "file_size_error": "not a directory"}


@dataclass(frozen=True)
class Source:
    """One place an asset is looked for, relative to a search root."""

    client: str
    kind: str  # "mcp_config" | "skills" | "rules"
    scope: str  # "user" | "project"
    parts: tuple[str, ...]
    parser: str = ""  # Parser key for a configuration file.
    pattern: str = ""  # Suffix that makes a file in this directory an asset.
    depth: int = 1  # How far below a Skills directory a SKILL.md is searched for.

    @property
    def key(self) -> str:
        return f"{self.client}/{self.scope}/{'/'.join(self.parts)}"


def _claude_desktop() -> tuple[str, ...]:
    if sys.platform == "darwin":
        return ("Library", "Application Support", "Claude", "claude_desktop_config.json")
    if os.name == "nt":
        return ("AppData", "Roaming", "Claude", "claude_desktop_config.json")
    return (".config", "Claude", "claude_desktop_config.json")


def _vscode_user() -> tuple[str, ...]:
    if sys.platform == "darwin":
        return ("Library", "Application Support", "Code", "User", "mcp.json")
    if os.name == "nt":
        return ("AppData", "Roaming", "Code", "User", "mcp.json")
    return (".config", "Code", "User", "mcp.json")


MCP_CONFIGS: tuple[Source, ...] = (
    Source("claude-code", "mcp_config", USER, (".claude.json",), "claude-code-user"),
    Source("claude-code", "mcp_config", PROJECT, (".mcp.json",), "mcp-servers"),
    Source("codex-cli", "mcp_config", USER, (".codex", "config.toml"), "codex-toml"),
    Source("cursor", "mcp_config", USER, (".cursor", "mcp.json"), "mcp-servers"),
    Source("cursor", "mcp_config", PROJECT, (".cursor", "mcp.json"), "mcp-servers"),
    Source("windsurf", "mcp_config", USER, (".codeium", "windsurf", "mcp_config.json"), "mcp-servers"),
    Source("windsurf", "mcp_config", PROJECT, (".windsurf", "mcp_config.json"), "mcp-servers"),
    Source("claude-desktop", "mcp_config", USER, _claude_desktop(), "mcp-servers"),
    Source("vscode", "mcp_config", USER, _vscode_user(), "vscode-servers"),
    Source("vscode", "mcp_config", PROJECT, (".vscode", "mcp.json"), "vscode-servers"),
)

SKILL_ROOTS: tuple[Source, ...] = (
    Source("claude-code", "skills", USER, (".claude", "skills")),
    Source("claude-code", "skills", PROJECT, (".claude", "skills")),
    # Installed plugins keep Skills several directories down; they are searched for, not listed.
    # The marketplace directories next to this one are catalogues, not installations.
    Source("claude-code", "skills", USER, (".claude", "plugins", "cache"), depth=8),
    Source("codex-cli", "skills", USER, (".codex", "skills")),
    Source("codex-cli", "skills", USER, (".agents", "skills")),
    Source("codex-cli", "skills", PROJECT, (".agents", "skills")),
    Source("cursor", "skills", USER, (".cursor", "skills")),
    Source("cursor", "skills", PROJECT, (".cursor", "skills")),
    Source("windsurf", "skills", USER, (".codeium", "windsurf", "skills")),
    Source("windsurf", "skills", PROJECT, (".windsurf", "skills")),
    Source("vscode", "skills", USER, (".copilot", "skills")),
    Source("vscode", "skills", PROJECT, (".github", "skills")),
)

RULE_FILES: tuple[Source, ...] = (
    Source("claude-code", "rules", USER, (".claude", "CLAUDE.md")),
    Source("claude-code", "rules", USER, (".claude", "rules"), pattern=".md"),
    Source("claude-code", "rules", PROJECT, ("CLAUDE.md",)),
    Source("claude-code", "rules", PROJECT, ("CLAUDE.local.md",)),
    Source("claude-code", "rules", PROJECT, (".claude", "CLAUDE.md")),
    Source("claude-code", "rules", PROJECT, (".claude", "rules"), pattern=".md"),
    Source("codex-cli", "rules", USER, (".codex", "AGENTS.md")),
    Source("codex-cli", "rules", PROJECT, ("AGENTS.md",)),
    Source("cursor", "rules", USER, (".cursor", "rules"), pattern=".mdc"),
    Source("cursor", "rules", PROJECT, (".cursor", "rules"), pattern=".mdc"),
    Source("cursor", "rules", PROJECT, (".cursorrules",)),
    Source("windsurf", "rules", USER, (".codeium", "windsurf", "memories"), pattern=".md"),
    Source("windsurf", "rules", PROJECT, (".windsurf", "rules"), pattern=".md"),
    Source("windsurf", "rules", PROJECT, (".windsurfrules",)),
    Source("vscode", "rules", PROJECT, (".github", "copilot-instructions.md")),
    Source("vscode", "rules", PROJECT, (".github", "instructions"), pattern=".instructions.md"),
)

SOURCES: tuple[Source, ...] = MCP_CONFIGS + SKILL_ROOTS + RULE_FILES
CLIENTS: tuple[str, ...] = ("claude-code", "codex-cli", "cursor", "windsurf", "claude-desktop", "vscode")


class Rejected(Exception):
    """A location could not be reached as expected. The reason is a fixed word, never a message."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Root:
    """A search root.

    ``path`` is the root as it was asked for, absolute and never resolved. ``identity`` is what
    the directory turned out to be once it was opened, and is demanded again every time the root
    is opened after that. ``problem`` is why the root could not be opened at all, when it could not.
    """

    label: str
    path: str
    scope: str
    identity: tuple[int, int] | None = None
    problem: str | None = None
    exclude: tuple[int, int] | None = None  # An identity (e.g. HOME under --no-home) never to enter.

    @property
    def key(self) -> str:
        """The path in the form paths are compared in, without touching the file system."""
        return normalize_lexical(self.path)


def inside(path: str, parent: str) -> bool:
    """Whether ``path`` is ``parent`` or below it, as written. Text only: nothing is resolved."""
    left, right = normalize_lexical(path), normalize_lexical(parent)
    return left == right or left.startswith(right.rstrip(os.sep) + os.sep)


def split_path(path: str) -> tuple[str, tuple[str, ...]]:
    """An absolute path as the anchor it starts from and the components below it."""
    if os.name != "nt":
        anchor, rest = os.sep, path
        parts = tuple(part for part in rest.split("/") if part)
        # On POSIX a backslash is a filename character, not a separator; never silently split it
        # into another directory, and refuse it explicitly because component names reject it.
        if any(part in (".", "..") or "\\" in part for part in parts):
            raise ValueError("a root is given as a plain absolute path")
        return anchor, parts
    drive, rest = os.path.splitdrive(path)
    anchor = drive + os.sep
    rest = rest.lstrip("\\")
    parts = tuple(part for part in re.split(r"[\\/]", rest) if part)
    if any(part in (".", "..") for part in parts):
        raise ValueError("a root is given as a plain absolute path")
    return anchor, parts


def _directory(opened: Any) -> OpenedDir:
    if isinstance(opened, OpenedDir):
        return opened
    opened.close()
    raise Rejected("not-a-directory")


def _reason(error: SafeFsError) -> str:
    """Why an object below a root was refused, as one fixed word."""
    if error.reason in ("missing", "link", "not-a-directory", "escape"):
        return {"missing": "absent", "escape": "replaced"}.get(error.reason, error.reason)
    return "unsafe-or-invalid"


def _descend(directory: OpenedDir, part: str, *, spelled: bool = False) -> OpenedDir:
    try:
        return directory.open_child_dir(part, spelled=spelled)
    except SafeFsError as error:
        raise Rejected(_reason(error)) from None
    except OSError as error:
        raise Rejected(sanitize.failure_class(error)) from error


@contextlib.contextmanager
def _walk(root: Root, parts: Sequence[str]) -> Iterator[list[OpenedDir]]:
    """The directories from the top of the file system down through ``root`` and ``parts`` below
    it, all open at once.

    Every component is opened relative to the one before it, so nothing on the way is a link. A
    root that was opened before must be the same directory it was then.
    """
    chain: list[OpenedDir] = []
    try:
        if root.problem:
            raise Rejected(root.problem)
        try:
            anchor, components = split_path(root.path)
        except ValueError as error:
            raise Rejected("unsafe-path") from error
        chain.append(_directory(open_path(anchor, **_OPEN_ROOT)))
        if root.exclude is not None and chain[-1].identity == root.exclude:
            raise Rejected("home-withheld")
        for component in components:
            chain.append(_descend(chain[-1], component, spelled=True))
            if root.exclude is not None and chain[-1].identity == root.exclude:
                raise Rejected("home-withheld")
        if root.identity is not None and chain[-1].identity != root.identity:
            raise Rejected("replaced")
        for part in parts:
            chain.append(_descend(chain[-1], part))
            if root.exclude is not None and chain[-1].identity == root.exclude:
                raise Rejected("home-withheld")
    except SafeFsError as error:
        _close(chain)
        raise Rejected(_reason(error)) from error
    except OSError as error:
        _close(chain)
        raise Rejected(sanitize.failure_class(error)) from error
    except BaseException:
        _close(chain)
        raise
    # Only the opening is translated into ``Rejected``. Whatever the caller does with the
    # directories once they are open is the caller's own error, and reaches the caller as it is.
    try:
        yield chain
    finally:
        _close(chain)


def _close(chain: list[OpenedDir]) -> None:
    for opened in reversed(chain):
        opened.close()


@contextlib.contextmanager
def open_root(root: Root) -> Iterator[tuple[OpenedDir, tuple[tuple[int, int], ...]]]:
    """A verified root: its directory open, and the identities of every directory on the way to
    it, for asking whether any of them is somewhere that is withheld."""
    with _walk(root, ()) as chain:
        yield chain[-1], tuple(opened.identity for opened in chain)


def locate(root: Root) -> Root:
    """Open the root and record what it is, so that every later opening can demand the same."""
    with open_root(root) as (directory, _):
        return replace(root, identity=directory.identity, problem=None)


def withered(root: Root, reason: str) -> Root:
    """A root that cannot be opened: nothing below it will be read, and every location under it
    is reported with the reason."""
    return replace(root, problem=reason)


@contextlib.contextmanager
def open_directory(root: Root, parts: Sequence[str]) -> Iterator[OpenedDir]:
    """A verified directory ``parts`` below ``root``, or ``Rejected`` saying why not.

    The root and every directory between it and this one stay open for as long as the directory
    is used, and everything below it is opened through it.
    """
    with _walk(root, parts) as chain:
        yield chain[-1]


def read_config(root: Root, parts: Sequence[str], maximum: int = sanitize.MAX_CONFIG_BYTES) -> bytes:
    """Read one configuration file below a root, or raise ``Rejected``.

    The file is read through its own directory, which is open, and is never a link or a file of
    more than one name.
    """
    with open_directory(root, parts[:-1]) as directory:
        try:
            return directory.read_file(parts[-1], maximum=maximum)
        except SafeFsError as error:
            raise Rejected(_file_reason(error)) from None


def _file_reason(error: SafeFsError) -> str:
    if error.reason == "limit":
        return "too-large"
    if error.reason == "special":
        return "linked-or-special-file"
    return _reason(error)


def bounded_entries(directory: OpenedDir, limit: int) -> Iterator[tuple[str, str]]:
    """At most ``limit`` + 1 entries: one more than the limit, so that the caller can tell."""
    for count, entry in enumerate(directory.entries()):
        if count > limit:
            return
        yield entry


def list_files(directory: OpenedDir, suffix: str, limit: int = MAX_FILES_PER_DIRECTORY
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
                visit: Callable[[str, OpenedDir], None]) -> SkillSearch:
    """Find the Skills below one Skills root and visit each where it is found.

    A directory holding ``SKILL.md`` is a Skill and is not descended into: Skills may carry
    sample Skills of their own under tests or examples. The search is bounded in depth, in the
    number of directories visited and in the number of Skills reported.

    ``visit`` is called with each Skill's path relative to the Skills directory and with the
    Skill's own directory, while every directory from the root down to it is open; whatever is to
    be read from the Skill must be read through that directory, before ``visit`` returns. The
    directory found and verified is the one that is read, never a later opening of its path.
    """
    found = SkillSearch()
    state = _Search(found, [MAX_DIRECTORIES_PER_ROOT], root.exclude)
    try:
        with open_directory(root, parts) as directory:
            _search(directory, "", 0, depth, state, visit)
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


def _search(directory: OpenedDir, relative: str, level: int, depth: int, state: _Search,
            visit: Callable[[str, OpenedDir], None]) -> None:
    """``level`` is 0 at the Skills directory itself and counts one per directory below it."""
    found = state.result
    if state.exclude is not None and directory.identity == state.exclude:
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
            with directory.open_child_dir(name) as child:
                if state.exclude is not None and child.identity == state.exclude:
                    found.rejected.append((relative + name, "home-withheld"))
                    continue
                _search(child, relative + name + "/", level + 1, depth, state, visit)
        except SafeFsError as error:
            found.rejected.append((relative + name, _reason(error)))
        except OSError as error:
            found.rejected.append((relative + name, sanitize.failure_class(error)))
