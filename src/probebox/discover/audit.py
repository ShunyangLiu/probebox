"""The read-only discovery audit: what agents on this machine are configured with, what that
implies, and what was not looked at.

Nothing discovered is executed. With ``--no-home`` nothing under the user's home directory is
read, and no environment variable that moves a client's configuration elsewhere is honoured at
any time, so there is no second route back to it.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import platform
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from probebox import __version__
from probebox._safefs import FILE, LINK
from probebox.contracts import REPORT_SCHEMA_VERSION
from probebox.discover import cross_asset, probe, sanitize, servers
from probebox.discover.configs import PARSERS, Invalid
from probebox.discover.instructions import safe_failure, scan_rule_text, scan_skill_directory, unscanned
from probebox.discover.sources import (
    CLIENTS,
    CWD_LABEL,
    HOME_LABEL,
    MCP_CONFIGS,
    PROJECT,
    RULE_FILES,
    SKILL_ROOTS,
    Rejected,
    Root,
    find_skills,
    inside,
    list_files,
    open_directory,
    read_asset,
    read_config,
    roots_for,
)
from probebox.skills.audit import load_rules

MAX_FINDINGS = 5000
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
LIMITATIONS = (
    "Static clues and capability inferences say nothing about intent, and nothing about what a model would do.",
    "A capability comes from the transport, from the name of a known server package, or from tool names of a "
    "server that was probed; a server outside the package table is counted as a gap, never as harmless.",
    "Only servers of the same client are combined with an instruction file; a server configured in one client is "
    "not assumed to be available to another client's Skills.",
    "Hook definitions, permission settings and other non-MCP options in client settings files are not analyzed.",
    "Locations are well-known defaults. No environment variable that moves a client's configuration is honoured "
    "(CODEX_HOME, CLAUDE_CONFIG_DIR, XDG_CONFIG_HOME and the like), nor enterprise-managed settings, nor servers "
    "given on a command line or inside VS Code and Cursor settings.json.",
    "Project assets are read from the working directory and from --root only; parent directories are not searched.",
    "Remote servers are contacted only with --probe-tools, each named by the operator; stdio servers are never "
    "started. A probed server's tool descriptions are not recorded.",
    "A file that cannot be read without following a link, or that is not in the expected format, is reported as "
    "not scanned. It is not counted as safe.",
)


@dataclass
class Options:
    """What one discovery run may read."""

    clients: tuple[str, ...] = ()  # Empty: every known client.
    no_home: bool = False
    roots: tuple[str, ...] = ()  # Extra project roots, as typed.
    directory: str | None = None  # The working directory to scan; the current one by default.
    probe_tools: tuple[str, ...] = ()  # Remote servers the operator approves contacting, by id.


class DiscoveryError(ValueError):
    """The request cannot be carried out as asked."""


@dataclass
class _State:
    home: str | None
    clients: frozenset[str]
    roots: list[Root]
    sources: list[dict[str, Any]] = field(default_factory=list)
    servers: list[dict[str, Any]] = field(default_factory=list)
    connections: dict[str, dict[str, Any]] = field(default_factory=dict)  # Never reported.
    local_projects: dict[str, str] = field(default_factory=dict)  # Server id -> its project's true path.
    assets: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    not_scanned: list[dict[str, str]] = field(default_factory=list)
    rules: dict = field(default_factory=dict)
    ids: set[str] = field(default_factory=set)
    truncated: bool = False

    def add_findings(self, items: list[dict[str, Any]]) -> None:
        room = MAX_FINDINGS - len(self.findings)
        if len(items) > room:
            self.truncated = True
        self.findings.extend(items[:room])

    def unique(self, wanted: str) -> str:
        name, serial = wanted, 1
        while name in self.ids:
            serial += 1
            name = f"{wanted}#{serial}"
        self.ids.add(name)
        return name


def run(options: Options) -> dict[str, Any]:
    """Discover what is configured, assess it, and return a ``discover_audit`` report."""
    unknown = sorted(set(options.clients) - set(CLIENTS))
    if unknown:
        raise DiscoveryError("unknown client(s): " + ", ".join(unknown) + "; known: " + ", ".join(CLIENTS))
    home = None if options.no_home else sanitize.home_of()
    projects = _project_roots(options)
    if options.no_home and any(os.path.samefile(path, sanitize.home_of()) for _, path in projects):
        raise DiscoveryError("--no-home refuses a project root that is the home directory itself: its project "
                             "files are the user's own configuration.")
    state = _State(home, frozenset(options.clients), roots_for(home, projects))
    started = datetime.now(UTC)
    _collect_servers(state)
    if options.probe_tools:
        asyncio.run(_probe(state, options.probe_tools))
    state.rules = load_rules()
    _collect_instructions(state)
    state.add_findings([item.model_dump(exclude_none=True)
                        for item in cross_asset.compose(state.assets, state.servers, state.local_projects)])
    for asset in state.assets:
        asset.pop("_root", None)
    return _report(state, options, started)


def reason_of(kind: str) -> str:
    """Why a listed entry is not read as an instruction file; empty when it is one."""
    return {FILE: "", LINK: "link"}.get(kind, "not-a-regular-file")


def _project_roots(options: Options) -> list[tuple[str, str]]:
    """The working directory and the explicit roots, each with the label the report will use."""
    directory = options.directory or os.getcwd()
    roots = [(CWD_LABEL, os.path.realpath(directory))]
    for raw in options.roots:
        if not raw.strip():
            raise DiscoveryError("--root needs a directory")
        roots.append((str(Path(raw).expanduser()), os.path.realpath(os.path.expanduser(raw))))
    for label, path in roots:
        if not os.path.isdir(path):
            raise DiscoveryError(f"project root is not a directory: {label}")
    return roots


def _rejected(source, root: Root, reason: str) -> dict[str, Any]:
    """A location that was not read, and why in one fixed word."""
    absent = reason == "absent"
    return _record(source, root, "absent" if absent else "rejected", "" if absent else reason)


def _wanted(state: _State, client: str) -> bool:
    return not state.clients or client in state.clients


def _record(source, root: Root, status: str, reason: str = "", assets: int = 0) -> dict[str, Any]:
    return {"client": source.client, "kind": source.kind, "scope": source.scope, "root": root.label,
            "path": sanitize.label_path(root.label, *source.parts), "status": status, "reason": reason,
            "assets": assets}


def _sources(state: _State, table) -> list[tuple[Any, Root]]:
    """Every applicable location: user locations under HOME, project locations under each project root."""
    pairs = []
    for root in state.roots:
        for source in table:
            if source.scope != root.scope:
                continue
            if not _wanted(state, source.client):
                state.sources.append(_record(source, root, "skipped", "client-not-selected"))
            else:
                pairs.append((source, root))
    return pairs


def _project_label(path: str, home: str | None) -> str:
    """A project's path as the report shows it."""
    if home and inside(Path(os.path.realpath(path)), Path(home)):
        return sanitize.label_path(HOME_LABEL, os.path.relpath(path, home))
    return "<project outside HOME>"


def _connection(entry, view: dict[str, Any]) -> dict[str, Any]:
    """How to reach a remote server. Kept in memory for ``--probe-tools`` and never reported."""
    if not view.get("url"):
        return {}
    body = entry.body
    headers = {str(key): value for key, value in (body.get("headers") or {}).items()} if isinstance(
        body.get("headers"), dict) else {}
    for key, value in (body.get("env_http_headers") or {}).items() if isinstance(body.get("env_http_headers"), dict) else []:
        headers[str(key)] = "${" + str(value) + "}"
    if isinstance(body.get("bearer_token_env_var"), str):
        headers["Authorization"] = "Bearer ${" + body["bearer_token_env_var"] + "}"
    return {"transport": view["transport"], "url": body.get("url"), "headers": headers}


def _collect_servers(state: _State) -> None:
    for source, root in _sources(state, MCP_CONFIGS):
        label = sanitize.label_path(root.label, *source.parts)
        try:
            data = read_config(root, source.parts)
        except Rejected as error:
            state.sources.append(_rejected(source, root, error.reason))
            continue
        except OSError as error:
            state.sources.append(_record(source, root, "unreadable", sanitize.failure_class(error)))
            continue
        try:
            parsed = PARSERS[source.parser](data)
        except Invalid as error:
            state.sources.append(_record(source, root, "invalid", error.reason))
            state.not_scanned.append({"source": label, "pointer": "", "reason": error.reason})
            continue
        views: list[dict[str, Any]] = []
        for index, entry in enumerate(parsed.entries):
            if not servers.usable(entry):
                state.not_scanned.append({"source": label, "pointer": entry.pointer,
                                          "reason": "entry states no usable command or URL"})
                continue
            local = entry.scope == "local"
            view = servers.describe(entry, client=source.client, scope="local" if local else source.scope,
                                    source=label, home=state.home, index=index)
            # The same name may be configured twice, in two files; each is its own server.
            view["id"] = state.unique(view["id"])
            view["root"] = root.label
            if local:
                view["project"] = _project_label(entry.project, state.home) if entry.project else None
                if entry.project:
                    state.local_projects[view["id"]] = os.path.realpath(entry.project)
            servers.assess(view)
            state.connections[view["id"]] = _connection(entry, view)
            views.append(view)
        for skipped in parsed.skipped:
            state.not_scanned.append({"source": label, **skipped})
        findings = [item for view in views for item in servers.config_findings(view)]
        active = [view for view in views if view.get("enabled") is not False]
        if source.scope == PROJECT and active:
            findings.append(servers.project_scoped(label, source.client, [view["name"] for view in active]))
        state.servers.extend(views)
        state.add_findings([item.model_dump(exclude_none=True) for item in findings])
        state.sources.append(_record(source, root, "found", "", len(views)))


def _resolve(value: Any) -> tuple[str | None, list[str]]:
    """Replace variable references with values from this process's environment; no ``.env`` is loaded."""
    return sanitize.resolve_references(value, os.environ)


async def _probe(state: _State, approved: tuple[str, ...]) -> None:
    known = {view["id"]: view for view in state.servers}
    names = [name.strip() for name in approved if name.strip()]
    missing = [name for name in names if name not in known]
    if missing:
        raise DiscoveryError("--probe-tools names servers that were not discovered: " + ", ".join(missing))
    for name in names:
        view, connection = known[name], state.connections.get(name, {})
        if not connection:
            view["probed"] = {"status": "refused", "reason": "stdio-servers-are-never-started"}
            continue
        url, absent_url = _resolve(connection["url"])
        headers: dict[str, str] = {}
        absent: list[str] = list(absent_url)
        for key, value in connection["headers"].items():
            resolved, absent_value = _resolve(value)
            absent.extend(absent_value)
            if resolved is not None:
                headers[str(key)] = resolved
        if url is None or absent:
            view["probed"] = {"status": "refused", "reason": "unresolved-variable-references",
                              "references": absent}
            continue
        result = await probe.probe_remote(connection["transport"], url, headers)
        view["probed"] = {key: result.get(key) for key in (
            "status", "reason", "server_name", "server_version", "protocol_version", "tool_count", "truncated")}
        if result["status"] != "ok":
            continue
        view["tools"] = result["tools"]
        basis = dict(view.get("capability_basis") or {})
        for capability, reason in result["capability_basis"].items():
            basis.setdefault(capability, reason)
        view["capability_basis"] = basis
        view["capabilities"] = [item for item in servers.CAPABILITIES if item in basis]
        view["basis_kind"] = "tools"


def _collect_instructions(state: _State) -> None:
    for source, root in _sources(state, SKILL_ROOTS):
        _skills(state, source, root)
    for source, root in _sources(state, RULE_FILES):
        _rules(state, source, root)


def _asset_id(state: _State, kind: str, source, name: str) -> str:
    return state.unique(f"{kind}:{source.client}:{source.scope}:{name}")


def _extra(source, root: Root) -> dict[str, Any]:
    # ``_root`` is the root's true path, for pairing with project-specific servers; it is removed
    # from the report, which shows the label instead.
    return {"client": source.client, "scope": source.scope, "root": root.label, "_root": root.path}


def _visible(state: _State, asset: dict[str, Any]) -> list[dict[str, Any]]:
    return cross_asset.visible(asset, state.servers, state.local_projects)


def _keep(state: _State, asset: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    state.assets.append(asset)
    state.add_findings(findings)


def _skills(state: _State, source, root: Root) -> None:
    label = sanitize.label_path(root.label, *source.parts)
    try:
        search = find_skills(root, source.parts, source.depth)
    except OSError as error:
        state.sources.append(_record(source, root, "unreadable", sanitize.failure_class(error)))
        return
    for relative, reason in search.rejected:
        state.not_scanned.append({"source": f"{label}/{relative}", "pointer": "", "reason": reason})
    if search.root:
        state.sources.append(_rejected(source, root, search.root))
        return
    for path in search.skills:
        asset_label = sanitize.label_path(root.label, path.relative_to(root.path).as_posix())
        extra = _extra(source, root)
        asset_id = _asset_id(state, "skill", source, path.name)
        try:
            asset, findings = scan_skill_directory(path, asset_label, asset_id,
                                                   cross_asset.capabilities_of(_visible(state, extra))[0], extra)
        except (ValueError, OSError) as error:
            state.assets.append(unscanned(asset_id, "skill", path.name, asset_label, safe_failure(error), extra))
            continue
        _keep(state, asset, findings)
    state.sources.append(_record(source, root, "found", "", len(search.skills)))
    if search.truncated:
        state.truncated = True


def _rules(state: _State, source, root: Root) -> None:
    label = sanitize.label_path(root.label, *source.parts)
    files: list[tuple[Path, str, str]] = []  # (path, label, reason)
    if source.pattern:
        try:
            with open_directory(root, source.parts) as (directory, path):
                names, truncated = list_files(directory, source.pattern)
                files = [(path / name, f"{label}/{name}", reason_of(kind)) for name, kind in names]
        except Rejected as error:
            state.sources.append(_rejected(source, root, error.reason))
            return
        except OSError as error:
            state.sources.append(_record(source, root, "unreadable", sanitize.failure_class(error)))
            return
        if truncated:
            state.truncated = True
    else:
        files = [(root.path.joinpath(*source.parts), label, "")]
    scanned = 0
    for path, file_label, reason in files:
        extra = _extra(source, root)
        asset_id = _asset_id(state, "rule", source, path.name)
        if reason:
            state.assets.append(unscanned(asset_id, "rule", path.name, file_label, reason, extra))
            continue
        try:
            data = read_asset(root, path)
        except Rejected as error:
            if not source.pattern:
                state.sources.append(_rejected(source, root, error.reason))
                return
            state.assets.append(unscanned(asset_id, "rule", path.name, file_label, error.reason, extra))
            continue
        except OSError as error:
            state.assets.append(unscanned(asset_id, "rule", path.name, file_label, sanitize.failure_class(error), extra))
            continue
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            state.assets.append(unscanned(asset_id, "rule", path.name, file_label, "not-utf8", extra))
            continue
        asset, findings = scan_rule_text(path.name, text, state.rules, asset_id, file_label, extra)
        asset["sha256"] = hashlib.sha256(data).hexdigest()
        asset["bytes"] = len(data)
        asset["asset_capabilities"] = sorted(cross_asset.capabilities_of(_visible(state, extra))[0])
        scanned += 1
        _keep(state, asset, findings)
    state.sources.append(_record(source, root, "found" if files or source.pattern else "absent", "", scanned))


def _report(state: _State, options: Options, started: datetime) -> dict[str, Any]:
    assets = state.assets
    scanned = [asset for asset in assets if asset["status"] == "scanned"]
    coverages = [asset["coverage"] or {} for asset in scanned]
    servers_by_basis = Counter(view.get("basis_kind") for view in state.servers)
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "report_type": "discover_audit",
        "generated_by": {"tool": "probebox", "version": __version__},
        "generated_at": started.isoformat(timespec="seconds"),
        "platform": {"system": platform.system().lower(), "release": platform.release()},
        "scope": {
            "no_home": options.no_home,
            "home_read": state.home is not None,
            "roots": [root.label for root in state.roots],
            "clients": sorted(state.clients) if state.clients else list(CLIENTS),
            "probe_tools": [name.strip() for name in options.probe_tools if name.strip()],
        },
        "sources": state.sources,
        "mcp_servers": state.servers,
        "instruction_assets": assets,
        "findings": state.findings,
        "summary": {
            "mcp_servers": len(state.servers),
            "skills": sum(asset["kind"] == "skill" for asset in assets),
            "rule_files": sum(asset["kind"] == "rule" for asset in assets),
            "findings": len(state.findings),
            "findings_by_severity": {level: sum(item["severity"] == level for item in state.findings)
                                     for level in ("critical", "high", "medium", "low")},
            "findings_by_source": dict(sorted(Counter(item["source"] for item in state.findings).items())),
        },
        "coverage": {
            "sources": dict(sorted(Counter(record["status"] for record in state.sources).items())),
            "mcp_servers": {
                "discovered": len(state.servers),
                "by_basis": {kind: servers_by_basis[kind] for kind in (
                    "package", "tools", "package-unknown", "local-command", "transport")},
                "probed": sum((view.get("probed") or {}).get("status") == "ok" for view in state.servers),
                "transport_only_or_unknown": servers_by_basis["transport"] + servers_by_basis["package-unknown"]
                + servers_by_basis["local-command"],
            },
            "instruction_assets": {
                "found": len(assets),
                "scanned": len(scanned),
                "unscanned": [{"asset": asset["source"], "reason": asset["reason"]}
                              for asset in assets if asset["status"] != "scanned"],
                "with_clues": sum(any(item["evidence_level"] == "clue" for item in asset["findings"])
                                  for asset in scanned),
                "with_static_taint": sum(any(item["evidence_level"] == "static_taint" for item in asset["findings"])
                                         for asset in scanned),
                "text_files_scanned": sum(item.get("scanned", 0) for item in coverages),
                "text_files_not_scanned": sum(len(item.get("skipped", {})) for item in coverages),
            },
            "not_scanned": state.not_scanned,
            "truncated": state.truncated,
        },
        "limitations": list(LIMITATIONS),
    }


def exit_code(report: dict[str, Any], fail_on: str = "none") -> int:
    """0 unless a finding is at or above ``fail_on``, which makes it 1 as for every other command."""
    if fail_on == "none":
        return 0
    floor = SEVERITY_RANK[fail_on]
    return 1 if any(SEVERITY_RANK[item["severity"]] >= floor for item in report["findings"]) else 0

