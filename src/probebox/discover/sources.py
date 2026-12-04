"""Where agents keep their configuration, Skills and rules, and how discovery may reach them.

The table lists well-known default locations only. No environment variable that moves a
client's configuration elsewhere is honoured (``CODEX_HOME``, ``CLAUDE_CONFIG_DIR``,
``XDG_CONFIG_HOME`` and the like), because an alternate root is another way back into HOME,
which ``--no-home`` exists to close.

Discovery uses fixed relative locations below verified roots, without following links.
"""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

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
    file_or_directory: bool = False

    @property
    def key(self) -> str:
        return f"{self.client}/{self.scope}/{'/'.join(self.parts)}"


def _claude_desktop() -> tuple[str, ...]:
    if sys.platform == "darwin":
        return ("Library", "Application Support", "Claude", "claude_desktop_config.json")
    if os.name == "nt":
        return ("AppData", "Roaming", "Claude", "claude_desktop_config.json")
    return (".config", "Claude", "claude_desktop_config.json")


def _vscode_user(*parts: str) -> tuple[str, ...]:
    if sys.platform == "darwin":
        return ("Library", "Application Support", "Code", "User", *parts)
    if os.name == "nt":
        return ("AppData", "Roaming", "Code", "User", *parts)
    return (".config", "Code", "User", *parts)


def _zed_user() -> tuple[str, ...]:
    if os.name == "nt":
        return ("AppData", "Roaming", "Zed", "settings.json")
    return (".config", "zed", "settings.json")


def _amp_settings(*, platform: str = os.name) -> tuple[str, ...]:
    if platform == "nt":
        return ("AppData", "Roaming", "amp", "settings.json")
    return (".config", "amp", "settings.json")


MCP_CONFIGS: tuple[Source, ...] = (
    Source("claude-code", "mcp_config", USER, (".claude.json",), "claude-code-user"),
    Source("claude-code", "mcp_config", PROJECT, (".mcp.json",), "mcp-servers"),
    Source("codex-cli", "mcp_config", USER, (".codex", "config.toml"), "codex-toml"),
    Source("cursor", "mcp_config", USER, (".cursor", "mcp.json"), "mcp-servers"),
    Source("cursor", "mcp_config", PROJECT, (".cursor", "mcp.json"), "mcp-servers"),
    Source("windsurf", "mcp_config", USER, (".codeium", "windsurf", "mcp_config.json"), "mcp-servers"),
    Source("windsurf", "mcp_config", PROJECT, (".windsurf", "mcp_config.json"), "mcp-servers"),
    Source("claude-desktop", "mcp_config", USER, _claude_desktop(), "mcp-servers"),
    Source("vscode", "mcp_config", USER, _vscode_user("mcp.json"), "vscode-servers"),
    Source("vscode", "mcp_config", PROJECT, (".vscode", "mcp.json"), "vscode-servers"),
    Source("gemini-cli", "mcp_config", USER, (".gemini", "settings.json"), "mcp-servers-jsonc"),
    Source("gemini-cli", "mcp_config", PROJECT, (".gemini", "settings.json"), "mcp-servers-jsonc"),
    Source("cline", "mcp_config", USER, (".cline", "data", "settings", "cline_mcp_settings.json"), "mcp-servers"),
    Source("roo-code", "mcp_config", USER, _vscode_user(
        "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), "mcp-servers"),
    Source("roo-code", "mcp_config", PROJECT, (".roo", "mcp.json"), "mcp-servers"),
    Source("zed", "mcp_config", USER, _zed_user(), "zed-context-servers"),
    Source("zed", "mcp_config", PROJECT, (".zed", "settings.json"), "zed-context-servers"),
    Source("opencode", "mcp_config", USER, (".config", "opencode", "opencode.json"), "opencode-mcp"),
    Source("opencode", "mcp_config", USER, (".config", "opencode", "opencode.jsonc"), "opencode-mcp"),
    Source("opencode", "mcp_config", PROJECT, ("opencode.json",), "opencode-mcp"),
    Source("opencode", "mcp_config", PROJECT, ("opencode.jsonc",), "opencode-mcp"),
    Source("openclaw", "mcp_config", USER, (".openclaw", "openclaw.json"), "openclaw-mcp"),
    Source("antigravity", "mcp_config", USER, (".gemini", "antigravity", "mcp_config.json"), "antigravity-mcp"),
    Source("antigravity", "mcp_config", USER, (".gemini", "config", "mcp_config.json"), "antigravity-mcp"),
    Source("antigravity", "mcp_config", PROJECT, (".agents", "mcp_config.json"), "antigravity-mcp"),
    Source("kiro", "mcp_config", USER, (".kiro", "settings", "mcp.json"), "mcp-servers"),
    Source("kiro", "mcp_config", PROJECT, (".kiro", "settings", "mcp.json"), "mcp-servers"),
    Source("amazon-q", "mcp_config", USER, (".aws", "amazonq", "mcp.json"), "mcp-servers"),
    Source("amazon-q", "mcp_config", PROJECT, (".amazonq", "mcp.json"), "mcp-servers"),
    Source("amp", "mcp_config", USER, _amp_settings(), "amp-mcp"),
    Source("amp", "mcp_config", PROJECT, (".amp", "settings.json"), "amp-mcp"),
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
    Source("gemini-cli", "skills", USER, (".gemini", "skills")),
    Source("gemini-cli", "skills", PROJECT, (".gemini", "skills")),
    Source("cline", "skills", USER, (".cline", "skills")),
    Source("cline", "skills", PROJECT, (".cline", "skills")),
    Source("roo-code", "skills", USER, (".roo", "skills")),
    Source("roo-code", "skills", PROJECT, (".roo", "skills")),
    Source("zed", "skills", USER, (".agents", "skills")),
    Source("zed", "skills", PROJECT, (".agents", "skills")),
    Source("opencode", "skills", USER, (".config", "opencode", "skills")),
    Source("opencode", "skills", PROJECT, (".opencode", "skills")),
    Source("openclaw", "skills", USER, (".openclaw", "skills")),
    Source("openclaw", "skills", USER, (".openclaw", "workspace", "skills")),
    Source("antigravity", "skills", USER, (".gemini", "antigravity", "skills")),
    Source("antigravity", "skills", USER, (".gemini", "config", "skills")),
    Source("antigravity", "skills", PROJECT, (".agent", "skills")),
    Source("antigravity", "skills", PROJECT, (".agents", "skills")),
    Source("kiro", "skills", USER, (".kiro", "skills")),
    Source("kiro", "skills", PROJECT, (".kiro", "skills")),
    Source("amp", "skills", USER, (".config", "amp", "skills")),
    Source("amp", "skills", PROJECT, (".amp", "skills")),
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
    Source("gemini-cli", "rules", USER, (".gemini", "GEMINI.md")),
    Source("gemini-cli", "rules", PROJECT, ("GEMINI.md",)),
    Source("cline", "rules", USER, (".cline", "rules"), pattern=".md"),
    Source("cline", "rules", PROJECT, (".clinerules",), pattern=".md", file_or_directory=True),
    Source("cline", "rules", PROJECT, (".cline", "rules"), pattern=".md"),
    Source("roo-code", "rules", USER, (".roo", "rules"), pattern=".md"),
    Source("roo-code", "rules", PROJECT, (".roo", "rules"), pattern=".md"),
    Source("zed", "rules", PROJECT, ("AGENTS.md",)),
    Source("opencode", "rules", PROJECT, ("AGENTS.md",)),
    Source("openclaw", "rules", USER, (".openclaw", "workspace", "AGENTS.md")),
    Source("antigravity", "rules", USER, (".gemini", "AGENTS.md")),
    Source("antigravity", "rules", USER, (".gemini", "config", "rules"), pattern=".md"),
    Source("antigravity", "rules", PROJECT, (".agent", "rules"), pattern=".md"),
    Source("antigravity", "rules", PROJECT, (".agents", "rules"), pattern=".md"),
    Source("kiro", "rules", USER, (".kiro", "steering"), pattern=".md"),
    Source("kiro", "rules", PROJECT, (".kiro", "steering"), pattern=".md"),
    Source("amazon-q", "rules", USER, (".amazonq", "rules"), pattern=".md"),
    Source("amazon-q", "rules", PROJECT, (".amazonq", "rules"), pattern=".md"),
    Source("amp", "rules", USER, (".config", "amp", "AGENTS.md")),
)

SOURCES: tuple[Source, ...] = MCP_CONFIGS + SKILL_ROOTS + RULE_FILES
CLIENTS: tuple[str, ...] = tuple(dict.fromkeys(source.client for source in MCP_CONFIGS))


class Rejected(Exception):
    """A location could not be reached as expected. The reason is a fixed word, never a message."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Root:
    """A search root.

    ``path`` preserves the operator's spelling and ``identity`` supports root deduplication.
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
    """Split a plain absolute path for the root checks and link diagnostic."""
    parsed = Path(path)
    if not parsed.is_absolute() or any(part in (".", "..") or "\\" in part for part in parsed.parts[1:]):
        raise ValueError("a root is given as a plain absolute path")
    return parsed.anchor, parsed.parts[1:]


def _reason(error: SafeFsError) -> str:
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
        raise Rejected(_file_reason(error)) from None


def _file_reason(error: SafeFsError) -> str:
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
