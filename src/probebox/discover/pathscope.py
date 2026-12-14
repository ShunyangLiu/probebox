"""Which directories a discovery run reads as project roots, and which named files it may read.

With ``--no-home`` a root that is the home directory, contains it, or is, contains or lies below a
user-scoped configuration location of the catalog is refused, and a file named by ``--baseline`` or
``--suppress-file`` is read only when it is an ordinary file inside a validated project root.
Directories are compared by identity, so another spelling of one directory — through a link, through
macOS's ``/System/Volumes/Data/Users`` or in another letter case on a case-insensitive volume — is
the same place as the catalog's spelling.
"""

from __future__ import annotations

import os
import stat
from dataclasses import replace
from pathlib import Path

from probebox._safefs import display_path, is_link, normalize_lexical, path_identity
from probebox.discover import catalog, sources
from probebox.discover.catalog import CWD_LABEL, PROJECT, USER
from probebox.discover.sources import Rejected, Root, inside, shown_root, split_path


class DiscoveryError(ValueError):
    """The request cannot be carried out as asked."""


def _identities_up(path: str) -> set[tuple[int, int]]:
    """The identities of ``path`` and every directory that contains it that can be inspected."""
    found: set[tuple[int, int]] = set()
    current = Path(path)
    while True:
        identity = path_identity(current)
        if identity is not None:
            found.add(identity)
        parent = current.parent
        if parent == current:
            return found
        current = parent


def _components_below(path: str | os.PathLike[str], parent: str) -> tuple[str, ...] | None:
    """Components of ``path`` below ``parent`` compared as text, or None when it is not below it."""
    left, right = normalize_lexical(os.fspath(path)), normalize_lexical(parent)
    if left == right:
        return ()
    prefix = right.rstrip(os.sep) + os.sep
    return tuple(left[len(prefix):].split(os.sep)) if left.startswith(prefix) else None


def _components_below_by_identity(path: str | os.PathLike[str],
                                  parent_identity: tuple[int, int]) -> tuple[str, ...] | None:
    """Components of ``path`` below the directory with ``parent_identity``, or None when it is not below it.

    The directory is found by identity, so two spellings of one directory (as macOS writes
    ``/System/Volumes/Data/Users`` and ``/Users``) count as the same place.
    """
    current = Path(path)
    trail: list[str] = []
    while True:
        if path_identity(current) == parent_identity:
            return tuple(trail[::-1])
        parent = current.parent
        if parent == current:
            return None
        trail.append(current.name)
        current = parent


def _user_locations() -> tuple[tuple[str, ...], ...]:
    """Every user-scoped location the discovery catalog reads, relative to HOME.

    A file's location brings the directory that keeps it with it: a root there is one of the
    client's own configuration directories even when the file itself is not directly under it.
    """
    tables = (catalog.MCP_CONFIGS, catalog.SKILL_ROOTS, catalog.RULE_FILES, catalog.HOOK_FILES,
              catalog.EXTENSION_ROOTS)
    found: set[tuple[str, ...]] = set()
    for table in tables:
        for source in table:
            if source.scope != USER:
                continue
            parts = tuple(os.path.normcase(part) for part in source.parts)
            found.add(parts)
            directory = source.kind == "skills" or bool(source.pattern) or source.depth > 1
            if not (directory or source.manifest or source.file_or_directory) and len(parts) > 1:
                found.add(parts[:-1])
    return tuple(sorted(found))


def _shares_location(relative: tuple[str, ...], location: tuple[str, ...]) -> bool:
    """Whether a path is, contains, or lies below the other, component by component."""
    shared = min(len(relative), len(location))
    return bool(shared) and relative[:shared] == location[:shared]


def _names_user_location(candidate: str, identity: tuple[int, int], home: str,
                         home_tree: set[tuple[int, int]],
                         locations: tuple[tuple[str, ...], ...]) -> bool:
    """Whether the directory at ``candidate`` is, contains, or lies below a user-scoped location.

    The answer is by directory identity on both sides, so a location spelled in another letter case
    on a case-insensitive volume matches the catalog's spelling. Directories at or above HOME are
    removed by ``home_tree``; they are refused by the home-root checks instead.
    """
    chain = _identities_up(candidate) - home_tree
    for parts in locations:
        location = os.path.join(home, *parts)
        if path_identity(location) in chain or identity in _identities_up(location):
            return True
    return False


def named_file(raw: str, option: str, *, no_home: bool, home: str | None,
               projects: list[Root]) -> Path:
    """A file the operator named with ``option``. It is reached without following a link. With
    ``--no-home`` a file that is the home directory or below it is read only when it is an ordinary
    file inside a project root that was validated for this run."""
    path = Path(os.path.abspath(os.path.expanduser(raw)))
    if not no_home:
        return path
    try:
        sources.open_root(Root(option, str(path.parent), PROJECT))
    except Rejected as error:
        if error.reason == "link":
            raise DiscoveryError(f"--no-home refuses a file reached through a link: {option} '{raw}'. "
                                 "A file is reached without following a link; give its plain path.") from None
    in_project = any(root.identity is not None
                     and _components_below_by_identity(path, root.identity) is not None for root in projects)
    home_identity = path_identity(home) if home is not None else None
    in_home = (home_identity is not None and _components_below_by_identity(path, home_identity) is not None
               ) or (home is not None and inside(str(path), home))
    if not in_project and in_home:
        raise DiscoveryError(f"--no-home refuses a file that is the home directory or below it: "
                             f"{option} '{raw}'. It is the user's own file unless it is inside a scanned project root.")
    return path


def _refuses_home_root(label: str) -> DiscoveryError:
    """The error for a root that would cover the user's own home directory under ``--no-home``."""
    return DiscoveryError(
        "--no-home refuses a project root that is the home directory or contains it: "
        f"'{label}'. Give a project directory below the home directory instead.")


def _refuses_user_location(label: str) -> DiscoveryError:
    """The error for a root that would read the user's own configuration as project files under ``--no-home``."""
    return DiscoveryError(
        "--no-home refuses a project root that is a user-scoped configuration location, lies below one, or "
        f"contains one: '{label}'. Give a project directory instead.")


def project_roots(*, directory: str | None, roots: tuple[str, ...], no_home: bool,
                  home: str | None) -> list[Root]:
    """The working directory and the explicit roots, each opened once and remembered by what it is.

    With ``--no-home`` a root that is the home directory, contains it, or overlaps a user-scoped
    configuration location of the catalog is refused before any directory is opened: it would cover
    or read the user's own configuration. A project directory below the home directory that is not
    such a location is a root like any other and is scanned for project-scoped locations only.
    Duplicate roots resolving to the same directory identity are collapsed.
    """
    cwd = os.path.abspath(directory or os.getcwd())
    # An error names a root as the operator gave it: --directory by its path, the default by $CWD.
    wanted: list[tuple[Root, str]] = [
        (Root(CWD_LABEL, cwd, PROJECT), cwd if directory else CWD_LABEL)]
    for raw in roots:
        if not raw.strip():
            raise DiscoveryError("--root needs a directory")
        path = os.path.abspath(os.path.expanduser(raw))
        # Called in the report by its path as a report shows one, so that a finding under it is written here
        # as it is read back from a report used as a baseline, and said to the operator by the path they gave.
        wanted.append((Root(shown_root(path), path, PROJECT, given=path), path))
    home_tree = _identities_up(home) if no_home and home is not None else set()
    home_identity = path_identity(home) if no_home and home is not None else None
    locations = _user_locations() if no_home else ()
    opened: list[Root] = []
    seen_identities: set[tuple[int, int]] = set()
    for candidate, label in wanted:
        if no_home and home is not None:
            if inside(home, candidate.path):
                raise _refuses_home_root(label)
            relative = _components_below(candidate.path, home)
            if relative is not None and any(_shares_location(relative, location) for location in locations):
                raise _refuses_user_location(label)
        try:
            _, identity = sources.open_root(candidate)
            root = replace(candidate, identity=identity)
        except Rejected as error:
            hint = _plain_hint(candidate.path) if error.reason == "link" else ""
            raise DiscoveryError(f"project root '{label}' is not a directory that can be read: {error.reason}. "
                                 f"A root is reached without following a link; give its plain path{hint}.") from None
        if no_home and home is not None:
            # The same checks by directory identity, for a path spelled another way than HOME's or in
            # another letter case on a case-insensitive volume.
            if identity in home_tree:
                raise _refuses_home_root(label)
            relative = (_components_below_by_identity(candidate.path, home_identity)
                        if home_identity is not None else None)
            if relative is not None:
                if not relative:
                    raise _refuses_home_root(label)
                if _names_user_location(candidate.path, identity, home, home_tree, locations):
                    raise _refuses_user_location(label)
        if root.identity is not None and root.identity in seen_identities:
            continue
        if root.identity is not None:
            seen_identities.add(root.identity)
        opened.append(root)
    return opened


def _plain_hint(path: str) -> str:
    """Where a path that runs through a link leads, to say so in the message that refuses it.

    Nothing is looked for where the link leads. The path is walked as the operator wrote it up to
    its first link, which is read, and the rest is joined on as text. If any earlier component is
    not a plain non-link directory (or cannot be inspected), the hint is omitted rather than
    probing further.
    """
    try:
        anchor, parts = split_path(path)
    except ValueError:
        return ""
    reached = anchor
    for position, part in enumerate(parts):
        step = os.path.join(reached, part)
        try:
            target = os.readlink(step)
        except OSError:
            try:
                info = os.lstat(step)
            except OSError:
                return ""
            if not stat.S_ISDIR(info.st_mode) or is_link(step):
                return ""
            reached = step
            continue
        remainder = os.path.join(*parts[position + 1:]) if position + 1 < len(parts) else ""
        if not os.path.isabs(target):
            target = os.path.join(reached, target)
        if os.name == "nt":
            target = display_path(target)
        plain = os.path.normpath(os.path.join(target, remainder)) if remainder else os.path.normpath(target)
        return f", which is '{plain}'" if plain != os.path.normpath(path) else ""
    return ""
