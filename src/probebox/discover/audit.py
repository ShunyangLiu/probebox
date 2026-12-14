"""The read-only discovery audit: what agents on this machine are configured with, what that
implies, and what was not looked at.

Nothing discovered is executed. With ``--no-home`` user-scoped locations below the home directory
are not read, a project root that is the home directory, contains it, or overlaps one of those
user-scoped locations is refused, and a project directory below the home directory is scanned as a
project root only; a file named by ``--baseline`` or ``--suppress-file`` is read there only when it
lies inside a scanned project root, and a file reached through a link is refused at any time. With
``--no-system`` nothing from the directories an administrator deploys to is read, and with
``--no-extensions`` nothing that installed extensions and plugins add. No environment variable that
moves a client's configuration elsewhere is honoured at any time, so there is no second route back
to the home directory.

Every root is reached by walking to it from the top of its file system without following a
link, and a root that cannot be reached that way is refused. Paths that
come from configuration files are never opened or resolved: they are compared as text with the
roots that were opened, and a project that is not one of them is reported under an opaque label.
"""

from __future__ import annotations

import asyncio
import os
import platform
import re
import stat
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from probebox import __version__, gate
from probebox._safefs import display_path, is_link, normalize_lexical, path_identity
from probebox.contracts import EXIT_BUDGET_EXCEEDED, REPORT_SCHEMA_VERSION
from probebox.discover import baseline, catalog, cross_asset, extensions, hooks, probe, sanitize, servers
from probebox.discover.approval import _TRANSPORTS, _headers_problem, _resolved, _url_problem, approval_token
from probebox.discover.catalog import (
    CLIENTS,
    CWD_LABEL,
    HOME_LABEL,
    MCP_CONFIGS,
    PROJECT,
    SYSTEM,
    SYSTEM_LABEL,
    USER,
    Source,
)
from probebox.discover.collect import OUTSIDE_ROOTS as OUTSIDE_ROOTS
from probebox.discover.collect import _collect_instructions, _collect_servers, add_servers
from probebox.discover.collect import reason_of as reason_of
from probebox.discover.sources import (
    Rejected,
    Root,
    inside,
    locate,
    open_root,
    record,
    shown_root,
    split_path,
    withered,
)
from probebox.skills.audit import load_rules

MAX_FINDINGS = 5000
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
LEVELS = ("critical", "high", "medium", "low")
INCOMPLETE = EXIT_BUDGET_EXCEEDED
_TOKEN = re.compile(r"[0-9a-f]{16}\Z")
LIMITATIONS = (
    "Static clues and capability inferences say nothing about intent, and nothing about what a model would do.",
    "A capability comes from the name of a known server package, or from tool names of a server that was probed; "
    "a server outside the package table is counted as a gap, never as harmless. That the client starts a local "
    "program or connects out is stated about the client, and is not counted as a capability of the agent.",
    "Only servers of the same client are combined with an instruction file or with each other, and only those "
    "presented together in one situation: a server kept for one project is never combined with a server kept for "
    "another.",
    "A hook is judged by the command as it is written: whether it fetches and runs, carries a credential, can send "
    "the event's data out, or runs an unpinned package. The script a hook calls is not read. An extension, plugin "
    "or power is known by the manifest that lists it and by the .mcp.json it carries; its code is not read.",
    "Locations are well-known defaults. No environment variable that moves a client's configuration is honoured "
    "(CODEX_HOME, CLAUDE_CONFIG_DIR, XDG_CONFIG_HOME and the like), nor servers passed only on a command line, "
    "nor policies delivered only through MDM or the Windows registry.",
    "Project assets are read from the working directory and from --root only; parent directories are not searched.",
    "A root is reached without following a link, and a root that cannot be reached that way is not read.",
    "Remote servers are contacted only with --probe-tools, each approved by the endpoint it names, and only over "
    "HTTP; stdio servers are never started and no tool is called. No redirect is followed. For the older SSE "
    "transport the server names where messages are posted, which must be on the approved origin. A probed "
    "server's tool descriptions are compared in memory with the tool names of other servers and never recorded.",
    "A file that cannot be read without following a link, or that is not in the expected format, is reported as "
    "not scanned. It is not counted as safe.",
)


@dataclass
class Options:
    """What one discovery run may read."""

    clients: tuple[str, ...] = ()  # Empty: every known client.
    no_home: bool = False
    no_system: bool = False
    no_extensions: bool = False
    roots: tuple[str, ...] = ()  # Extra project roots, as typed.
    directory: str | None = None  # The working directory to scan; the current one by default.
    probe_tools: tuple[str, ...] = ()  # Remote servers the operator approves contacting, as id@token.
    baseline: str | None = None  # Historical discover_audit JSON for offline drift detection.
    fail_on_drift: bool = False
    ignore_rules: tuple[str, ...] = ()  # Repeatable rule IDs to suppress auditably.
    suppress_file: str | None = None  # YAML/JSON file with auditable suppression rules.


class DiscoveryError(ValueError):
    """The request cannot be carried out as asked."""


@dataclass
class _State:
    home_status: str  # "read", "withheld" (--no-home) or "unavailable".
    clients: frozenset[str]
    roots: list[Root]
    system_status: str = "withheld"  # "read", "withheld" (--no-system) or "unavailable".
    sources: list[dict[str, Any]] = field(default_factory=list)
    servers: list[dict[str, Any]] = field(default_factory=list)
    hooks: list[dict[str, Any]] = field(default_factory=list)
    connections: dict[str, dict[str, Any]] = field(default_factory=dict)  # Never reported.
    tool_descriptions: dict[str, dict[str, str]] = field(default_factory=dict)  # In-memory only; never reported.
    local_projects: dict[str, str] = field(default_factory=dict)  # Server id -> its project's path, as written.
    projects: dict[str, str] = field(default_factory=dict)  # Such a path -> the label it is reported under.
    assets: list[dict[str, Any]] = field(default_factory=list)
    instruction_paths: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    mcp_config_paths: dict[str, list[dict[str, Any]]] = field(default_factory=dict)  # Path -> first client's servers.
    suppression_rules: list[baseline.SuppressionRule] = field(default_factory=list)
    suppressed: list[dict[str, Any]] = field(default_factory=list)
    suppressed_total: int = 0
    kept: dict[str, list[dict[str, Any]]] = field(default_factory=lambda: {level: [] for level in LEVELS})
    totals: Counter = field(default_factory=Counter)  # Every active finding produced, by severity.
    by_source: Counter = field(default_factory=Counter)  # The same, by source.
    not_scanned: list[dict[str, str]] = field(default_factory=list)
    rules: dict = field(default_factory=dict)
    ids: set[str] = field(default_factory=set)
    incomplete: bool = False  # Budget or size limit prevented evaluating some input.
    findings_truncated: bool = False  # Every finding was counted, but display list hit MAX_FINDINGS.
    no_extensions: bool = False  # With it, the Skills a plugin store keeps are not looked for either.
    exclusive: dict[str, str] = field(default_factory=dict)  # Client -> the file that states all of its servers.

    @property
    def authorized_projects(self) -> dict[str, str]:
        return {root.key: root.label for root in self.roots if root.scope == PROJECT and root.problem is None}

    def add_findings(self, items: Iterable[dict[str, Any]]) -> None:
        """Count every active finding (moving suppressed ones to ``suppressed`` with audit metadata)
        and keep the most severe ones when there are more than a report holds."""
        held = sum(len(bucket) for bucket in self.kept.values())
        today = baseline.today() if self.suppression_rules else None
        for item in items:
            if today is not None and (rule := baseline.match_suppression(item, self.suppression_rules, today=today)):
                self.suppressed_total += 1
                if len(self.suppressed) < MAX_FINDINGS:
                    self.suppressed.append({**item, "suppression": rule.audit_record()})
                continue
            level = item["severity"]
            self.totals[level] += 1
            self.by_source[item["source"]] += 1
            self.kept[level].append(item)
            held += 1
            if held > MAX_FINDINGS:
                for drop_level in reversed(LEVELS):
                    if self.kept[drop_level]:
                        self.kept[drop_level].pop(0)
                        self.findings_truncated = True
                        held -= 1
                        break

    def omitted(self) -> int:
        """How many of the active findings produced the report does not hold."""
        return sum(self.totals.values()) - sum(len(items) for items in self.kept.values())

    @property
    def findings(self) -> list[dict[str, Any]]:
        return [item for level in LEVELS for item in self.kept[level]]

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
    if options.fail_on_drift and not options.baseline:
        raise DiscoveryError("--fail-on-drift requires --baseline PATH")
    approved = _approvals(options.probe_tools)
    home_path = sanitize.home_of()  # Looked at even when withheld: a root or a named file must not lead back to it.
    home = None if options.no_home else home_path
    projects = _project_roots(options, home_path)  # Validated first: a named file may lie inside a scanned root.
    earlier = _named_file(options.baseline, "--baseline", options, home_path, projects) if options.baseline else None
    named = _named_file(options.suppress_file, "--suppress-file", options, home_path, projects
                        ) if options.suppress_file else None
    try:
        baseline_doc = baseline.load_baseline(earlier) if earlier is not None else None
        suppression_rules = baseline.load_suppressions(options.ignore_rules, named)
    except baseline.BaselineError as error:
        raise DiscoveryError(str(error)) from None

    home_status, home_root = _home_root(home)
    system_status, sys_roots = _system_roots(options, home_path)
    roots = ([home_root] if home_root else []) + sys_roots + projects
    state = _State(
        home_status, frozenset(options.clients), roots,
        system_status=system_status, suppression_rules=suppression_rules, no_extensions=options.no_extensions,
    )
    started = datetime.now(UTC)
    _collect_servers(state, MCP_CONFIGS)
    if options.no_system:
        _withheld(state, catalog.SYSTEM_SOURCES, "system-disabled")
    else:
        _collect_servers(state, tuple(s for s in catalog.SYSTEM_SOURCES if s.kind == "mcp_config"))
        # An administrator's file that states a client's whole set of servers counts from the moment the
        # client can read it, with servers in it or without: nothing else of the client's is presented.
        state.exclusive = {client: name for client, name in catalog.EXCLUSIVE_MCP.items() if any(
            item["client"] == client and item["status"] == "found" and item["path"].endswith("/" + name)
            for item in state.sources)}
    extensions.collect_extensions(state, add_servers, disabled=options.no_extensions)
    if approved:  # After every server is known, and before anything is judged.
        asyncio.run(_probe(state, approved))
    hooks.collect(state, catalog.HOOK_FILES, home=home)
    if not options.no_system:
        hooks.collect(state, tuple(s for s in catalog.SYSTEM_SOURCES if s.kind == "hooks"), home=home)
    state.rules = load_rules()
    _collect_instructions(state)
    state.add_findings(
        item.model_dump(exclude_none=True)
        for item in cross_asset.iter_compose(state.assets, state.servers, state.local_projects,
                                             state.authorized_projects, exclusive=state.exclusive))
    state.add_findings(
        item.model_dump(exclude_none=True)
        for item in cross_asset.iter_server_findings(state.servers, state.local_projects,
                                                     state.authorized_projects,
                                                     tool_descriptions=state.tool_descriptions,
                                                     exclusive=state.exclusive))
    state.tool_descriptions.clear()
    for asset in state.assets:
        asset.pop("_root", None)
        asset.pop("_placements", None)
    for server in state.servers:
        server.pop("_identity_key", None)
    report = _report(state, options, list(approved), started)
    if baseline_doc is not None:
        report["drift"] = baseline.compute_drift(report, baseline_doc)
        report["summary"]["drift_changes"] = report["drift"]["total_changes"]
    return report


def _withheld(state: _State, table: tuple[Source, ...], reason: str) -> None:
    """Say, for every location that was switched off, that it was not looked for and why."""
    for source in table:
        wanted = not state.clients or source.client in state.clients
        state.sources.append(record(source, Root(SYSTEM_LABEL, "", SYSTEM, base=source.base), "skipped",
                                   reason if wanted else "client-not-selected"))


def _approvals(raw: tuple[str, ...]) -> dict[str, str]:
    """What the operator approved, server by server: ``<id>@<probe_token>``.

    A token is what a listing gives for the endpoint and credential references a server has at
    that time. A server named without one approves nothing: an id alone says which entry to read,
    not where it would lead or with what. Explicit empty segments and conflicting tokens for the
    same server id are refused rather than silently dropped or overwritten.
    """
    approved: dict[str, str] = {}
    for entry in raw:
        stripped = entry.strip()
        if not stripped:
            raise DiscoveryError("--probe-tools names each server as <id>@<probe_token>, both copied from a "
                                 "discovery report; an empty approval is not valid.")
        items: list[str] = []
        for segment in stripped.split(","):
            parts = segment.split()
            if not parts:
                raise DiscoveryError("--probe-tools contains an empty entry; each server must be "
                                     "<id>@<probe_token>.")
            items.extend(parts)
        for item in items:
            name, sep, token = item.partition("@")
            if not sep or not name or not _TOKEN.fullmatch(token):
                raise DiscoveryError("--probe-tools names each server as <id>@<probe_token>, both copied from a "
                                     "discovery report; an id alone approves nothing.")
            if name in approved and approved[name] != token:
                raise DiscoveryError(f"--probe-tools specifies conflicting approval tokens for server '{name}'.")
            approved[name] = token
    return approved


def _identity_of(path: str | None) -> tuple[int, int] | None:
    """A directory's identity without visiting its contents."""
    return None if path is None else path_identity(path)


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
            return tuple(os.path.normcase(part) for part in reversed(trail))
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
            if source.scope != catalog.USER:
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


def _named_file(raw: str, option: str, options: Options, home_path: str | None,
                projects: list[Root]) -> Path:
    """A file the operator named with ``option``. It is reached without following a link. With
    ``--no-home`` a file that is the home directory or below it is read only when it is an ordinary
    file inside a project root that was validated for this run."""
    path = Path(os.path.abspath(os.path.expanduser(raw)))
    if not options.no_home:
        return path
    try:
        open_root(Root(option, str(path.parent), PROJECT))
    except Rejected as error:
        if error.reason == "link":
            raise DiscoveryError(f"--no-home refuses a file reached through a link: {option} '{raw}'. "
                                 "A file is reached without following a link; give its plain path.") from None
    in_project = any(root.identity is not None
                     and _components_below_by_identity(path, root.identity) is not None for root in projects)
    home_identity = _identity_of(home_path)
    in_home = (home_identity is not None and _components_below_by_identity(path, home_identity) is not None
               ) or (home_path is not None and inside(str(path), home_path))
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


def _project_roots(options: Options, home: str | None) -> list[Root]:
    """The working directory and the explicit roots, each opened once and remembered by what it is.

    With ``--no-home`` a root that is the home directory, contains it, or overlaps a user-scoped
    configuration location of the catalog is refused before any directory is opened: it would cover
    or read the user's own configuration. A project directory below the home directory that is not
    such a location is a root like any other and is scanned for project-scoped locations only.
    Duplicate roots resolving to the same directory identity are collapsed.
    """
    directory = os.path.abspath(options.directory or os.getcwd())
    # An error names a root as the operator gave it: --directory by its path, the default by $CWD.
    wanted: list[tuple[Root, str]] = [
        (Root(CWD_LABEL, directory, PROJECT), directory if options.directory else CWD_LABEL)]
    for raw in options.roots:
        if not raw.strip():
            raise DiscoveryError("--root needs a directory")
        path = os.path.abspath(os.path.expanduser(raw))
        # Called in the report by its path as a report shows one, so that a finding under it is written here
        # as it is read back from a report used as a baseline, and said to the operator by the path they gave.
        wanted.append((Root(shown_root(path), path, PROJECT, given=path), path))
    home_tree = _identities_up(home) if options.no_home and home is not None else set()
    home_identity = _identity_of(home) if options.no_home else None
    locations = _user_locations() if options.no_home else ()
    roots: list[Root] = []
    seen_identities: set[tuple[int, int]] = set()
    for candidate, label in wanted:
        if options.no_home and home is not None:
            if inside(home, candidate.path):
                raise _refuses_home_root(label)
            relative = _components_below(candidate.path, home)
            if relative is not None and any(_shares_location(relative, location) for location in locations):
                raise _refuses_user_location(label)
        try:
            _, identity = open_root(candidate)
            root = replace(candidate, identity=identity)
        except Rejected as error:
            hint = _plain_hint(candidate.path) if error.reason == "link" else ""
            raise DiscoveryError(f"project root '{label}' is not a directory that can be read: {error.reason}. "
                                 f"A root is reached without following a link; give its plain path{hint}.") from None
        if options.no_home and home is not None:
            # The same checks by directory identity, for a path spelled another way than HOME's.
            if identity in home_tree:
                raise _refuses_home_root(label)
            relative = (_components_below_by_identity(candidate.path, home_identity)
                        if home_identity is not None else None)
            if relative is not None and (not relative
                                         or any(_shares_location(relative, loc) for loc in locations)):
                raise _refuses_home_root(label) if not relative else _refuses_user_location(label)
        if root.identity is not None and root.identity in seen_identities:
            continue
        if root.identity is not None:
            seen_identities.add(root.identity)
        roots.append(root)
    return roots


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


def _home_root(home: str | None) -> tuple[str, Root | None]:
    """HOME as a root: opened like any other, and withheld whole when it cannot be opened."""
    if home is None:
        return "withheld", None
    try:
        return "read", locate(Root(HOME_LABEL, home, USER))
    except Rejected as error:
        return "unavailable", withered(Root(HOME_LABEL, home, USER), error.reason)


def _system_roots(options: Options, home_path: str | None) -> tuple[str, list[Root]]:
    """Fixed system-managed root directories for the current platform, unless ``--no-system``."""
    if options.no_system:
        return "withheld", []
    exclude = _identity_of(home_path) if options.no_home else None
    roots: list[Root] = []
    any_read = False
    for base_key, base_path in catalog.SYSTEM_BASES.items():
        label = f"{SYSTEM_LABEL}/{base_key}"
        candidate = Root(label, base_path, SYSTEM, exclude=exclude, base=base_key)
        try:
            roots.append(locate(candidate))
            any_read = True
        except Rejected as error:
            roots.append(withered(candidate, error.reason))
    return ("read" if any_read else "unavailable"), roots


async def _probe(state: _State, approved: dict[str, str]) -> None:
    known = {view["id"]: view for view in state.servers}
    missing = [name for name in approved if name not in known]
    if missing:
        raise DiscoveryError("--probe-tools names servers that were not discovered: " + ", ".join(missing))
    for name, token in approved.items():
        view, connection = known[name], state.connections.get(name, {})
        transports = _TRANSPORTS.get(str(connection.get("transport")), ())
        if not transports:
            view["probed"] = {"status": "refused", "reason": "stdio-servers-are-never-started"}
            continue
        header_issue = _headers_problem(connection.get("headers") or {})
        if header_issue:
            view["probed"] = {"status": "refused", "reason": header_issue}
            continue
        url, headers, absent = _resolved(connection)
        if url is None or absent:
            view["probed"] = {"status": "refused", "reason": "unresolved-variable-references",
                              "references": [sanitize.variable_name(item) for item in absent]}
            continue
        problem = _url_problem(url) or _headers_problem(headers)
        if problem:
            view["probed"] = {"status": "refused", "reason": problem}
            continue
        if approval_token(transports, url, connection) != token:
            # The configuration or the environment changed since the approval was given.
            view["probed"] = {"status": "refused", "reason": "approval-does-not-match"}
            continue
        # Tool descriptions are kept for this run only, to compare with other servers' tool names.
        with probe.capture_descriptions() as descriptions:
            result = await probe.probe_remote(transports, url, headers)
        view["probed"] = {key: result.get(key) for key in (
            "status", "reason", "server_name", "server_version", "protocol_version", "tool_count", "truncated",
            "budget_exhausted")}
        if (result.get("truncated") or result.get("budget_exhausted")
                or result.get("reason") in ("response-too-large", "timeout")):
            state.incomplete = True
        if result["status"] != "ok":
            continue
        state.tool_descriptions[view["id"]] = dict(descriptions)
        view["tools"] = result["tools"]
        basis = dict(view.get("capability_basis") or {})
        for capability, reason in result["capability_basis"].items():
            basis.setdefault(capability, reason)
        view["capability_basis"] = basis
        view["capabilities"] = [item for item in servers.CAPABILITIES if item in basis]
        view["basis_kind"] = "tools"


def _report(state: _State, options: Options, approved: list[str], started: datetime) -> dict[str, Any]:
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
            "home": state.home_status,
            "no_system": options.no_system,
            "system": state.system_status,
            "no_extensions": options.no_extensions,
            # The path of a root given with --root, as it was given; a root the report calls by a label
            # keeps its path out of the report.
            "roots": [root.given or root.label for root in state.roots],
            "clients": sorted(state.clients) if state.clients else list(CLIENTS),
            "probe_tools": approved,
        },
        "sources": state.sources,
        "mcp_servers": state.servers,
        "hooks": state.hooks,
        "instruction_assets": assets,
        "findings": state.findings,
        "suppressed": state.suppressed,
        "drift": None,
        "summary": {
            "mcp_servers": len(state.servers),
            "hooks": len(state.hooks),
            "skills": sum(asset["kind"] == "skill" for asset in assets),
            "rule_files": sum(asset["kind"] == "rule" for asset in assets),
            # Every active (unsuppressed) finding produced, whether or not the report still holds it.
            "findings": sum(state.totals.values()),
            "suppressed_findings": state.suppressed_total,
            "drift_changes": 0,
            "findings_by_severity": {level: state.totals[level] for level in LEVELS},
            "findings_by_source": dict(sorted(state.by_source.items())),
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
                "with_clues": sum((asset.get("counts") or {}).get("clue", 0) > 0 for asset in scanned),
                "with_static_taint": sum((asset.get("counts") or {}).get("static_taint", 0) > 0 for asset in scanned),
                "text_files_scanned": sum(item.get("scanned", 0) for item in coverages),
                "text_files_not_scanned": sum(len(item.get("skipped", {})) for item in coverages),
            },
            "not_scanned": state.not_scanned,
            "findings_omitted": state.omitted(),
            "findings_truncated": state.findings_truncated,
            "incomplete": state.incomplete,
            "truncated": state.incomplete or state.findings_truncated,
        },
        "limitations": list(LIMITATIONS),
    }


def exit_code(report: dict[str, Any], fail_on: str = "none", *, fail_on_drift: bool = False) -> int:
    """0 unless a finding is at or above ``fail_on`` or, with ``fail_on_drift``, this run differs from
    its baseline; either makes it 1, as for every other command.

    The count is of every finding produced that was not suppressed, not only of those the report
    holds. When neither gate has anything and a budget limit left part of the input unexamined
    (``coverage.incomplete``), the answer is INCOMPLETE (3) rather than 0: what was left
    unexamined might have held one. Display truncation alone (``findings_truncated`` without
    ``incomplete``) still evaluated and counted every finding, so it exits 0 then. Without either
    gate there is nothing to tell, and the report says what was left out.
    """
    coverage = report["coverage"]
    return gate.exit_code(
        fail_on=fail_on, counts=report["summary"]["findings_by_severity"],
        drift=(bool((report.get("drift") or {}).get("has_drift")) if fail_on_drift else None),
        incomplete=bool(coverage.get("incomplete", coverage.get("truncated", False))))
