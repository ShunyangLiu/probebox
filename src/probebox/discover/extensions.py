"""MCP servers that installed extensions, plugins and powers add.

An editor extension (VS Code, VS Code Insiders, Cursor, Windsurf, Kiro) is read only when the
installation manifest lists it, and only for the ``.mcp.json`` at its root: the extension's code
is never opened. A plugin or power store (Claude Code plugins, Codex plugins, Copilot plugins,
Kiro powers) is searched to a fixed depth for the manifest each carries. VS Code's own user
settings are read for their ``mcp.servers`` table and nothing else. What all of them add is
reported like any other server, in the ``extension`` scope: it applies wherever that client runs.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from probebox._safefs import DIR, FILE, LINK, SafeFsError, child_path, normalize_lexical, read_bounded
from probebox.discover import configs, sanitize
from probebox.discover.catalog import EXTENSION, EXTENSION_ROOTS, USER, Source
from probebox.discover.sources import (
    MAX_DIRECTORY_ENTRIES,
    Rejected,
    Root,
    bounded_entries,
    open_directory,
    read_config,
    record,
)

if TYPE_CHECKING:
    from probebox.discover.audit import _State

MAX_EXTENSIONS = 500  # Entries of one installation manifest that are followed.
MAX_MANIFESTS = 200  # Manifest files one store yields.
MAX_DIRECTORIES = 500  # Directories one store visits before its search stops.
_SKIPPED = frozenset({"node_modules", "__pycache__", ".git", ".trash", ".set-aside"})
_MANIFESTS = (".mcp.json", "mcp.json")  # The latter is what a Kiro power names its manifest.
_REASONS = {"missing": "absent", "limit": "too-large", "special": "linked-or-special-file"}

Ingest = Callable[..., int]


def _note(state: _State, label: str, reason: str, pointer: str = "") -> None:
    state.incomplete = state.incomplete or reason == "too-large"
    state.not_scanned.append({"source": label, "pointer": pointer, "reason": reason})


def _reject(state: _State, source: Source, root: Root, reason: str) -> None:
    absent = reason == "absent"
    state.sources.append(record(source, root, "absent" if absent else "rejected", "" if absent else reason))


def _file(state: _State, source: Source, root: Root, ingest: Ingest, parts: tuple[str, ...]) -> int:
    """The servers of one manifest below ``root``, added to the report as this client's own."""
    label = sanitize.label_path(root.label, *parts)
    try:
        data = read_config(root, parts)
    except Rejected as error:
        if error.reason != "absent":
            _note(state, label, error.reason)
        return 0
    except OSError as error:
        _note(state, label, sanitize.failure_class(error))
        return 0
    try:
        parsed = configs.PARSERS[source.parser](data)
    except configs.Invalid as error:
        _note(state, label, error.reason)
        return 0
    return ingest(state, parsed, client=source.client, scope=EXTENSION, label=label, root_label=root.label,
                  canonical=normalize_lexical(os.path.join(root.path, *parts)))


def _listed_dir(root: Root, source: Source, name: str, resolved_base: Path) -> tuple[str, ...] | str | None:
    """The directory one entry of the installation manifest names, by its ``relativeLocation`` below
    the extensions directory.

    That is the only path followed: the absolute ``location.path`` each entry also carries is
    never resolved, since resolving a path read from a file could reach a network share. The
    directory is reached from the verified root without following a link, and
    ``Path.resolve().is_relative_to()`` decides that it is inside the extensions directory.
    """
    text = name.strip()
    parts = tuple(piece for piece in text.replace("\\", "/").split("/") if piece)
    if (not text or "\x00" in text or text.startswith(("/", "\\")) or text[1:2] == ":" or not parts
            or any(piece in (".", "..") for piece in parts)):
        return "unsafe-path"
    try:
        directory = open_directory(root, (*source.parts, *parts))
    except Rejected as error:
        return None if error.reason == "absent" else error.reason
    try:
        resolved = directory.resolve()
    except OSError:
        return "unsafe-or-invalid"
    return parts if resolved != resolved_base and resolved.is_relative_to(resolved_base) else "escape"


def _from_manifest(state: _State, source: Source, root: Root, directory: Path, ingest: Ingest) -> None:
    manifest_label = sanitize.label_path(root.label, *source.parts, "extensions.json")
    try:
        data = read_bounded(child_path(directory, "extensions.json"), sanitize.MAX_CONFIG_BYTES, check_parents=False)
    except SafeFsError as error:
        if error.reason == "missing":
            # The directory is there, but the editor never installed anything into it.
            state.sources.append(record(source, root, "skipped", "no-installation-manifest"))
            return
        _note(state, manifest_label, _REASONS.get(error.reason, error.reason))
        state.sources.append(record(source, root, "rejected", _REASONS.get(error.reason, error.reason)))
        return
    except OSError as error:
        state.sources.append(record(source, root, "unreadable", sanitize.failure_class(error)))
        return
    try:
        entries = configs.load_json(data)
    except configs.Invalid as error:
        state.sources.append(record(source, root, "invalid", error.reason))
        _note(state, manifest_label, error.reason)
        return
    if not isinstance(entries, list):
        state.sources.append(record(source, root, "invalid", "not-a-list"))
        _note(state, manifest_label, "not-a-list")
        return
    state.incomplete = state.incomplete or len(entries) > MAX_EXTENSIONS
    resolved_base, seen, reached = directory.resolve(), set(), 0
    total = 0
    for index, entry in enumerate(entries[:MAX_EXTENSIONS]):
        # Only a name below the extensions directory is followed; an entry without one names nothing.
        if not isinstance(entry, dict) or not isinstance(entry.get("relativeLocation"), str):
            continue
        checked = _listed_dir(root, source, entry["relativeLocation"], resolved_base)
        if isinstance(checked, str):
            _note(state, manifest_label, checked, f"extensions[{index}]")
        elif checked is not None and checked not in seen:
            seen.add(checked)
            reached += 1
            for filename in _MANIFESTS:
                total += _file(state, source, root, ingest, (*source.parts, *checked, filename))
    state.sources.append(record(source, root, "found" if reached else "absent", "", total))


def _from_settings(state: _State, source: Source, root: Root, ingest: Ingest) -> None:
    """VS Code's user ``settings.json``: of it, only the ``mcp.servers`` table is read."""
    label = sanitize.label_path(root.label, *source.parts)
    try:
        data = read_config(root, source.parts)
    except Rejected as error:
        _reject(state, source, root, error.reason)
        return
    except OSError as error:
        state.sources.append(record(source, root, "unreadable", sanitize.failure_class(error)))
        return
    try:
        document = configs.load_json(data, comments=True)
    except configs.Invalid as error:
        state.sources.append(record(source, root, "invalid", error.reason))
        _note(state, label, error.reason)
        return
    if not isinstance(document, dict):
        state.sources.append(record(source, root, "invalid", "not-an-object"))
        _note(state, label, "not-an-object")
        return
    nested = document["mcp"].get("servers") if isinstance(document.get("mcp"), dict) else None
    table = document.get("mcp.servers", nested)  # A settings file may write the key with its dot.
    if table is None:
        state.sources.append(record(source, root, "absent"))
        return
    try:
        parsed = configs.parse_vscode(json.dumps({"servers": table}).encode())
    except configs.Invalid as error:
        state.sources.append(record(source, root, "invalid", error.reason))
        _note(state, label, error.reason, "mcp.servers")
        return
    total = ingest(state, parsed, client=source.client, scope=USER, label=label, root_label=root.label)
    state.sources.append(record(source, root, "found", "", total))


def _search(state: _State, source: Source, root: Root, directory: Path, below: tuple[str, ...], level: int,
            resolved_base: Path, found: list[tuple[str, ...]], budget: list[int]) -> bool:
    """Collect the manifests of one plugin store: those directly in a directory and, down to the
    depth limit, those below it. Returns whether a limit cut the search short. A link is never
    followed, whether it names a manifest or a directory."""
    budget[0] -= 1
    if budget[0] < 0:
        return True
    shown = sanitize.label_path(root.label, *source.parts, *below)
    below_dirs: list[str] = []
    for count, (name, kind) in enumerate(bounded_entries(directory, MAX_DIRECTORY_ENTRIES)):
        if count == MAX_DIRECTORY_ENTRIES:
            return True
        if kind == FILE and name in _MANIFESTS:
            if len(found) >= MAX_MANIFESTS:
                return True  # One manifest more than a store may yield: cut here, and say so.
            found.append((*below, name))
        elif kind == LINK and (name in _MANIFESTS or not name.startswith(".")):
            # A manifest behind a link is not read, and that is said; other hidden links are only noise.
            state.not_scanned.append({"source": f"{shown}/{sanitize.component(name)}", "pointer": "", "reason": "link"})
        elif kind == DIR and level < source.depth and name not in _SKIPPED:
            below_dirs.append(name)
    for name in sorted(below_dirs):
        try:
            child = child_path(directory, name)
            inside = child.resolve().is_relative_to(resolved_base)
        except (SafeFsError, OSError):
            continue
        if inside and _search(state, source, root, child, (*below, name), level + 1, resolved_base, found, budget):
            return True
    return False


def _from_store(state: _State, source: Source, root: Root, directory: Path, ingest: Ingest) -> None:
    found: list[tuple[str, ...]] = []
    if _search(state, source, root, directory, (), 0, directory.resolve(), found, [MAX_DIRECTORIES]):
        state.incomplete = True
        state.not_scanned.append({"source": sanitize.label_path(root.label, *source.parts), "pointer": "",
                                  "reason": "search-limit-reached"})
    total = sum(_file(state, source, root, ingest, (*source.parts, *parts)) for parts in found)
    state.sources.append(record(source, root, "found" if total else "absent", "", total))


def collect_extensions(state: _State, ingest: Ingest, *, disabled: bool = False) -> None:
    """Add the servers that installed extensions, plugins and powers provide."""
    for root in (item for item in state.roots if item.scope == USER):
        for source in EXTENSION_ROOTS:
            if state.clients and source.client not in state.clients:
                state.sources.append(record(source, root, "skipped", "client-not-selected"))
                continue
            if disabled:
                state.sources.append(record(source, root, "skipped", "extensions-disabled"))
                continue
            if source.parser == "vscode-user-settings":
                _from_settings(state, source, root, ingest)
                continue
            try:
                directory = open_directory(root, source.parts)
            except Rejected as error:
                _reject(state, source, root, error.reason)
            except OSError as error:
                state.sources.append(record(source, root, "unreadable", sanitize.failure_class(error)))
            else:
                if source.manifest:
                    _from_manifest(state, source, root, directory, ingest)
                else:
                    _from_store(state, source, root, directory, ingest)
