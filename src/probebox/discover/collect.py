"""Collect and assess what the roots hold: MCP configuration (in files of their own, in system
directories, and in what extensions and plugins add), Skills, and rule files."""

from __future__ import annotations

import hashlib
import os
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from probebox._safefs import FILE, LINK, SafeFsError, child_path, normalize_lexical, read_bounded
from probebox.discover import catalog, cross_asset, sanitize, servers
from probebox.discover.approval import _connection, _describe_probe
from probebox.discover.configs import PARSERS, Invalid, is_opencode_disable_override
from probebox.discover.instructions import (
    relative_path,
    safe_failure,
    scan_rule_text,
    scan_skill_directory,
    unscanned,
)
from probebox.discover.sources import (
    Rejected,
    Root,
    find_skills,
    inside,
    list_files,
    open_directory,
    read_config,
)
from probebox.discover.sources import record as _record

if TYPE_CHECKING:
    from probebox.discover.audit import _State

OUTSIDE_ROOTS = "<project outside the scanned roots>"
_reasons = {"limit": "too-large", "special": "linked-or-special-file", "missing": "absent", "link": "link",
            "escape": "replaced", "not-a-directory": "not-a-directory"}


def reason_of(kind: str) -> str:
    """Why a listed entry is not read as an instruction file; empty when it is one."""
    return {FILE: "", LINK: "link"}.get(kind, "not-a-regular-file")


def _rejected(source, root: Root, reason: str) -> dict[str, Any]:
    """A location that was not read, and why in one fixed word."""
    absent = reason == "absent"
    return _record(source, root, "absent" if absent else "rejected", "" if absent else reason)


def _sources(state: _State, table) -> list[tuple[Any, Root]]:
    """Every applicable location: under HOME for the user, under each project root for a project,
    and under the system directories an administrator deploys to."""
    pairs = []
    for root in state.roots:
        for source in table:
            if source.scope != root.scope or (source.scope == catalog.SYSTEM and source.base != root.base):
                continue
            if state.clients and source.client not in state.clients:
                state.sources.append(_record(source, root, "skipped", "client-not-selected"))
            elif state.no_extensions and source.kind == "skills" and source.depth > 1:
                # Only a plugin store's Skills are searched for below the directory, and --no-extensions
                # leaves what plugins add. A user's and a project's own Skills are listed, and still read.
                state.sources.append(_record(source, root, "skipped", "extensions-disabled"))
            else:
                pairs.append((source, root))
    return pairs


def _project_label(state: _State, key: str) -> str:
    """A project's path as the report shows it: under a root that was opened, or not at all.

    The path is compared as text with the roots. It is never opened or resolved to find out where
    it leads: that could reach a network share, and the audit is offline.
    """
    for root in state.roots:
        if root.problem is None and inside(key, root.path):
            below = os.path.relpath(key, root.path)
            return root.label if below == os.curdir else sanitize.label_path(root.label, *below.split(os.sep))
    if key not in state.projects:
        number = len(state.projects) + 1
        state.projects[key] = OUTSIDE_ROOTS if number == 1 else f"{OUTSIDE_ROOTS[:-1]} #{number}>"
    return state.projects[key]


def add_servers(state: _State, parsed, *, client: str, scope: str, label: str, root_label: str,
                canonical: str | None = None) -> int:
    """Describe, assess and add the servers of one parsed configuration file.

    ``canonical`` is the file's path as text. Two clients that read one file (Claude Code and
    GitHub Copilot both read the workspace-root ``.mcp.json``) report its servers once, under the
    first of them, with the other named as sharing them.
    """
    if canonical and (first := state.mcp_config_paths.get(canonical)) and first[0]["client"] != client:
        for view in first:
            if client not in view.setdefault("shared_clients", []):
                view["shared_clients"].append(client)
        return len(first)
    views: list[dict[str, Any]] = []
    for index, entry in enumerate(parsed.entries):
        disabled_override = client == "opencode" and is_opencode_disable_override(entry.body)
        if not disabled_override and not servers.usable(entry):
            state.not_scanned.append({"source": label, "pointer": entry.pointer,
                                      "reason": "entry states no usable command or URL"})
            continue
        local = entry.scope == "local"
        view = servers.describe(entry, client=client, scope="local" if local else scope,
                                source=label, home=_home_path(state), index=index)
        # The same name may be configured twice, in two files; each is its own server.
        view["id"] = state.unique(view["id"])
        view["root"] = root_label
        if local:
            key = normalize_lexical(entry.project) if entry.project else ""
            view["project"] = _project_label(state, key) if entry.project else None
            if entry.project:
                state.local_projects[view["id"]] = key
        servers.assess(view)
        connection = _connection(entry, view)
        state.connections[view["id"]] = connection
        _describe_probe(view, connection)
        views.append(view)
    for skipped in parsed.skipped:
        state.not_scanned.append({"source": label, **skipped})
    if canonical:
        state.mcp_config_paths.setdefault(canonical, views)
    state.servers.extend(views)
    state.add_findings(
        item.model_dump(exclude_none=True)
        for view in views
        for item in servers.config_findings(view)
    )
    active = [view for view in views if view.get("enabled") is not False]
    if scope == catalog.PROJECT and active:
        state.add_findings([servers.project_scoped(label, client, [view["name"] for view in active]).model_dump(
            exclude_none=True)])
    return len(views)


def _parse(state: _State, source, root: Root, label: str, parts: tuple[str, ...]) -> int:
    """The servers of one configuration file below ``root``; -1 when the file is not in its format."""
    try:
        data = read_config(root, parts)
    except Rejected as error:
        if error.reason == "too-large":
            state.incomplete = True
        raise
    try:
        parsed = PARSERS[source.parser](data)
    except Invalid as error:
        state.not_scanned.append({"source": label, "pointer": "", "reason": error.reason})
        return -1
    return add_servers(state, parsed, client=source.client, scope=source.scope, label=label, root_label=root.label,
                       canonical=normalize_lexical(os.path.join(root.path, *parts)))


def _collect_servers(state: _State, table=catalog.MCP_CONFIGS) -> None:
    for source, root in _sources(state, table):
        if source.pattern:  # A directory of parts, each a file of the same format.
            _server_parts(state, source, root)
            continue
        label = sanitize.label_path(root.label, *source.parts)
        try:
            count = _parse(state, source, root, label, tuple(source.parts))
        except Rejected as error:
            state.sources.append(_rejected(source, root, error.reason))
            continue
        except OSError as error:
            state.sources.append(_record(source, root, "unreadable", sanitize.failure_class(error)))
            continue
        state.sources.append(_record(source, root, "invalid" if count < 0 else "found",
                                     state.not_scanned[-1]["reason"] if count < 0 else "", max(count, 0)))


def _server_parts(state: _State, source, root: Root) -> None:
    """Every file of a directory that holds a configuration in parts."""
    base = sanitize.label_path(root.label, *source.parts)
    try:
        names, truncated = list_files(open_directory(root, source.parts), source.pattern)
    except Rejected as error:
        state.sources.append(_rejected(source, root, error.reason))
        return
    except OSError as error:
        state.sources.append(_record(source, root, "unreadable", sanitize.failure_class(error)))
        return
    state.incomplete = state.incomplete or truncated
    total = 0
    for name in names:
        label = f"{base}/{sanitize.component(name)}"
        try:
            total += max(0, _parse(state, source, root, label, (*source.parts, name)))
        except Rejected as error:
            state.incomplete = state.incomplete or error.reason == "too-large"
            state.not_scanned.append({"source": label, "pointer": "", "reason": error.reason})
        except OSError as error:
            state.not_scanned.append({"source": label, "pointer": "", "reason": sanitize.failure_class(error)})
    state.sources.append(_record(source, root, "found" if names else "absent", "", total))


def _home_path(state: _State) -> str | None:
    return next((root.path for root in state.roots if root.scope == catalog.USER), None)


def _collect_instructions(state: _State) -> None:
    for source, root in _sources(state, catalog.SKILL_ROOTS):
        _skills(state, source, root)
    for source, root in _sources(state, catalog.RULE_FILES):
        _rules(state, source, root)
    for asset in state.assets:
        placements = list(cross_asset.placements(asset))
        scanned = asset["status"] == "scanned"
        capabilities = [_capabilities(state, placement) if scanned else [] for placement in placements]
        if scanned:
            asset["asset_capabilities"] = capabilities[0]
        if len(placements) > 1:
            asset["placements"] = [
                {"client": placement["client"], "scope": placement["scope"],
                 "root": sanitize.REDACTED if sanitize.secret_like(placement["root"]) else placement["root"],
                 "capabilities": caps}
                for placement, caps in zip(placements, capabilities, strict=True)
            ]


def _asset_id(state: _State, kind: str, placement: dict[str, Any], name: str) -> str:
    return state.unique(f"{kind}:{placement['client']}:{placement['scope']}:{name}")


def _extra(source, root: Root) -> dict[str, Any]:
    # ``_root`` is the root's path as written, for pairing with project-specific servers; it is
    # removed from the report, which shows the label instead.
    return {"client": source.client, "scope": source.scope, "root": root.label, "_root": root.key}


def _capabilities(state: _State, placement: dict[str, Any]) -> list[str]:
    """What the tools available to this placement can do across its contexts."""
    return sorted({
        capability
        for situation in cross_asset.contexts(placement, state.servers, state.local_projects,
                                              state.authorized_projects, exclusive=state.exclusive)
        for server in situation.servers
        for capability in server.get("capabilities") or ()
    })


def _keep(state: _State, key: tuple[str, str], asset: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    coverage = asset.get("coverage") or {}
    if coverage.get("incomplete") or any(
        str(reason).startswith("finding limit exceeded") for reason in coverage.get("partial", {}).values()
    ):
        state.incomplete = True  # A document or analyzer budget left part of this asset unexamined.
    state.instruction_paths[key] = asset
    state.assets.append(asset)
    state.add_findings(findings)


def _existing_asset(state: _State, key: tuple[str, str], placement: dict[str, Any]) -> dict[str, Any] | None:
    asset = state.instruction_paths.get(key)
    if asset is not None and not any(
        placement.items() <= existing.items() for existing in cross_asset.placements(asset)
    ):
        logical_id = _asset_id(state, asset["kind"], placement, asset["name"])
        asset.setdefault("_placements", []).append({**placement, "id": logical_id})
    return asset


def _skills(state: _State, source, root: Root) -> None:
    label = sanitize.label_path(root.label, *source.parts)
    search = find_skills(root, source.parts, source.depth, lambda relative, directory: _skill(
        state, source, root, relative, directory))
    for relative, reason in search.rejected:
        state.not_scanned.append({"source": f"{label}/{relative_path(relative)}", "pointer": "",
                                  "reason": reason})
    if search.root:
        state.sources.append(_rejected(source, root, search.root))
        return
    state.sources.append(_record(source, root, "found" if search.found else "absent", "", search.found))
    if search.truncated:
        state.incomplete = True


def _skill(state: _State, source, root: Root, relative: str, directory: Path) -> None:
    """Scan one Skill from its verified directory."""
    name = relative.rsplit("/", 1)[-1]
    asset_label = sanitize.label_path(root.label, *source.parts, *relative_path(relative).split("/"))
    extra = _extra(source, root)
    key = ("skill", normalize_lexical(os.fspath(directory)))
    if _existing_asset(state, key, extra) is not None:
        return
    asset_id = _asset_id(state, "skill", extra, sanitize.component(name))
    try:
        asset, findings = scan_skill_directory(directory, name, asset_label, asset_id, extra, exclude=root.exclude)
    except (ValueError, OSError) as error:
        if isinstance(error, SafeFsError) and error.reason == "home-withheld":
            reason = "home-withheld"
            state.not_scanned.append({"source": asset_label, "pointer": "", "reason": reason})
        else:
            reason = "too-large" if (isinstance(error, SafeFsError) and error.reason == "limit") or (
                "limit exceeded" in str(error).lower() or "too many" in str(error).lower()) else safe_failure(error)
        if reason == "too-large":
            state.incomplete = True
        asset = unscanned(asset_id, "skill", sanitize.component(name), asset_label, reason, extra)
        findings = []
    _keep(state, key, asset, findings)


def _rules(state: _State, source, root: Root) -> None:
    if source.pattern:
        scanned = 0
        try:
            directory = open_directory(root, source.parts)
            names, truncated = list_files(directory, source.pattern)
            for name in names:
                scanned += _rule_file(state, source, root, directory, name)
        except Rejected as error:
            if source.file_or_directory and error.reason == "not-a-directory":
                _rules(state, replace(source, pattern=""), root)
                return
            state.sources.append(_rejected(source, root, error.reason))
            return
        except SafeFsError as error:
            state.sources.append(_rejected(source, root, _reasons.get(error.reason, "unsafe-or-invalid")))
            return
        except OSError as error:
            state.sources.append(_record(source, root, "unreadable", sanitize.failure_class(error)))
            return
        if truncated:
            state.incomplete = True
        state.sources.append(_record(source, root, "found" if names else "absent", "", scanned))
        return
    try:
        directory = open_directory(root, source.parts[:-1])
        label = sanitize.label_path(root.label, *source.parts)
        scanned = _rule_file(state, source, root, directory, source.parts[-1], label=label)
    except Rejected as error:
        if error.reason == "too-large":
            state.incomplete = True
        state.sources.append(_rejected(source, root, error.reason))
        return
    except SafeFsError as error:
        state.sources.append(_rejected(source, root, _reasons.get(error.reason, "unsafe-or-invalid")))
        return
    except OSError as error:
        state.sources.append(_record(source, root, "unreadable", sanitize.failure_class(error)))
        return
    state.sources.append(_record(source, root, "found", "", scanned))


def _rule_file(state: _State, source, root: Root, directory: Path, name: str, label: str | None = None) -> int:
    """Scan a rule or memory file below its verified directory. Return 1 when scanned.

    For a file among many, anything that keeps it from being read makes it an asset that was not
    scanned; the listing already promised to look at it.
    """
    label = label if label is not None else f"{sanitize.label_path(root.label, *source.parts)}/{sanitize.component(name)}"
    extra = _extra(source, root)
    key = ("rule", normalize_lexical(os.fspath(directory / name)))
    existing = _existing_asset(state, key, extra)
    if existing is not None:
        if not source.pattern and existing["status"] == "unscanned" and existing["reason"] != "not-utf8":
            raise Rejected(existing["reason"])
        return int(existing["status"] == "scanned")
    asset_id = _asset_id(state, "rule", extra, sanitize.component(name))
    try:
        data = read_bounded(child_path(directory, name), sanitize.MAX_TEXT_BYTES, check_parents=False)
    except SafeFsError as error:
        reason = _reasons.get(error.reason, "unsafe-or-invalid")
        if reason == "too-large":
            state.incomplete = True
        if not source.pattern:
            raise Rejected(reason) from None
        _keep(state, key, unscanned(asset_id, "rule", sanitize.component(name), label, reason, extra), [])
        return 0
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        _keep(state, key, unscanned(asset_id, "rule", sanitize.component(name), label, "not-utf8", extra), [])
        return 0
    asset, findings = scan_rule_text(name, text, state.rules, asset_id, label, extra)
    asset["sha256"] = hashlib.sha256(data).hexdigest()
    asset["bytes"] = len(data)
    _keep(state, key, asset, findings)
    return 1
