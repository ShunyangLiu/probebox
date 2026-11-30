"""Where agents keep their configuration, Skills and rules, and how discovery may reach them.

The table lists well-known default locations only. No environment variable that moves a
client's configuration elsewhere is honoured (``CODEX_HOME``, ``CLAUDE_CONFIG_DIR``,
``XDG_CONFIG_HOME`` and the like), because an alternate root is another way back into HOME,
which ``--no-home`` exists to close. Every path below a root is opened through the link-safe
reader, so a symbolic link or junction on the way is refused rather than followed.
"""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from probebox._safefs import DIR, FILE, LINK, OpenedDir, SafeFsError, open_path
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
    """A path could not be reached as expected. The reason is a fixed word, never a message."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Root:
    """A search root: a directory verified to be real each time it is opened."""

    label: str
    path: Path  # In its true form; no link is on the way down from here.
    scope: str


def roots_for(home: str | None, project_roots: Sequence[tuple[str, Path]]) -> list[Root]:
    """The roots a scan may read: HOME unless withheld, then the working directory and explicit roots."""
    roots = [Root(HOME_LABEL, Path(home), USER)] if home is not None else []
    return roots + [Root(label, Path(path), PROJECT) for label, path in project_roots]


def inside(path: Path, parent: Path) -> bool:
    """Whether ``path`` is ``parent`` or below it, comparing true forms."""
    left, right = os.path.normcase(str(path)), os.path.normcase(str(parent))
    return left == right or left.startswith(right.rstrip(os.sep) + os.sep)


@contextlib.contextmanager
def open_directory(root: Root, parts: Sequence[str]) -> Iterator[tuple[OpenedDir, Path]]:
    """A verified directory ``parts`` below ``root``, or ``Rejected`` saying why not.

    Each component is opened relative to the one before it without following links, so the
    directory yielded is reached through real directories only.
    """
    chain: list[OpenedDir] = []
    try:
        current = open_path(root.path, file_maximum=0, file_kind_error="not a directory",
                            file_size_error="not a directory")
        if not isinstance(current, OpenedDir):
            current.close()
            raise Rejected("not-a-directory")
        chain.append(current)
        path = root.path
        for part in parts:
            kinds = dict(current.entries())
            if part not in kinds:
                raise Rejected("absent")
            if kinds[part] == LINK:
                raise Rejected("link")
            if kinds[part] != DIR:
                raise Rejected("not-a-directory")
            current = current.child_dir(part)
            chain.append(current)
            path = path / part
        yield current, path
    except SafeFsError as error:
        raise Rejected("unsafe-or-invalid") from error
    except OSError as error:
        raise Rejected(sanitize.failure_class(error)) from error
    finally:
        for opened in reversed(chain):
            opened.close()


def read_config(root: Root, parts: Sequence[str], maximum: int = sanitize.MAX_CONFIG_BYTES) -> bytes:
    """Read one configuration file below a root, or raise ``Rejected``."""
    return read_file_below(root, parts, maximum)


def read_asset(root: Root, path: Path, maximum: int = sanitize.MAX_TEXT_BYTES) -> bytes:
    """Read one instruction file at a verified location below a root, or raise ``Rejected``."""
    return read_file_below(root, path.relative_to(root.path).parts, maximum)


def read_file_below(root: Root, parts: Sequence[str], maximum: int) -> bytes:
    """Read one regular file by its path below a root. Each directory on the way and the file
    itself are checked through handles; a link is refused, never followed."""
    with open_directory(root, parts[:-1]) as (directory, _):
        kinds = dict(directory.entries())
        if parts[-1] not in kinds:
            raise Rejected("absent")
        if kinds[parts[-1]] == LINK:
            raise Rejected("link")
        if kinds[parts[-1]] != FILE:
            raise Rejected("not-a-regular-file")
        return directory.read_file(parts[-1], maximum=maximum)


def list_files(directory: OpenedDir, suffix: str, limit: int = MAX_FILES_PER_DIRECTORY
                ) -> tuple[list[tuple[str, str]], bool]:
    """Files ending in ``suffix`` directly in a directory, by name and kind, and whether that is
    all of them."""
    names = sorted((name, kind) for name, kind in directory.entries() if name.endswith(suffix))
    return (names[:limit], True) if len(names) > limit else (names, False)


@dataclass
class SkillSearch:
    """What a search below one Skills directory found."""

    skills: list[Path] = field(default_factory=list)  # Directories holding a SKILL.md.
    rejected: list[tuple[str, str]] = field(default_factory=list)  # (relative path, reason)
    truncated: bool = False
    root: str = ""  # Why the Skills directory itself could not be opened, when it could not.


def find_skills(root: Root, parts: Sequence[str], depth: int) -> SkillSearch:
    """Skill directories below one Skills root.

    A directory holding ``SKILL.md`` is a Skill and is not descended into: Skills may carry
    sample Skills of their own under tests or examples. The search is bounded in depth, in the
    number of directories visited and in the number of Skills reported.
    """
    found = SkillSearch()
    try:
        with open_directory(root, parts) as (directory, path):
            _search_skills(directory, path, path, 0, depth, found, [MAX_DIRECTORIES_PER_ROOT])
    except Rejected as error:
        found.root = error.reason
    return found


def _search_skills(directory: OpenedDir, path: Path, base: Path, level: int, depth: int, found: SkillSearch,
                   budget: list[int]) -> None:
    """``level`` is 0 at the Skills directory itself and counts one per directory below it."""
    if len(found.skills) >= MAX_SKILLS_PER_ROOT or budget[0] <= 0:
        found.truncated = True
        return
    budget[0] -= 1
    entries = sorted(directory.entries())
    if len(entries) > MAX_DIRECTORY_ENTRIES:
        found.truncated = True
        entries = entries[:MAX_DIRECTORY_ENTRIES]
    if ("SKILL.md", LINK) in entries:
        found.rejected.append((path.relative_to(base).joinpath("SKILL.md").as_posix(), "link"))
        return
    if ("SKILL.md", FILE) in entries:
        found.skills.append(path)
        return
    if level >= depth:
        return
    for name, kind in entries:
        if name.startswith(".") or name in _SKIPPED_DIRECTORIES:
            continue
        relative = path.relative_to(base) / name
        if kind == LINK:
            found.rejected.append((relative.as_posix(), "link"))
        elif kind == DIR:
            try:
                with directory.child_dir(name) as child:
                    _search_skills(child, path / name, base, level + 1, depth, found, budget)
            except SafeFsError:
                found.rejected.append((relative.as_posix(), "unsafe-or-invalid"))
