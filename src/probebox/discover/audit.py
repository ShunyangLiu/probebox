"""The read-only discovery audit: what agents on this machine are configured with, what that
implies, and what was not looked at.

Nothing discovered is executed. With ``--no-home`` nothing below the user's home directory is
read, and no environment variable that moves a client's configuration elsewhere is honoured at
any time, so there is no second route back to it.

Every root is reached by walking to it from the top of its file system without following a
link, and is refused when it is the home directory, below it, or reached through it. Paths that
come from configuration files are never opened or resolved: they are compared as text with the
roots that were opened, and a project that is not one of them is reported under an opaque label.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import platform
import re
import stat
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote_plus, urlsplit

import httpx2

from probebox import __version__
from probebox._safefs import FILE, LINK, SafeFsError, display_path, is_link, normalize_lexical, path_identity
from probebox.contracts import EXIT_BUDGET_EXCEEDED, REPORT_SCHEMA_VERSION
from probebox.discover import cross_asset, probe, sanitize, servers
from probebox.discover.configs import PARSERS, Invalid
from probebox.discover.instructions import (
    relative_path,
    safe_failure,
    scan_rule_text,
    scan_skill_directory,
    unscanned,
)
from probebox.discover.sources import (
    CLIENTS,
    CWD_LABEL,
    HOME_LABEL,
    MCP_CONFIGS,
    PROJECT,
    RULE_FILES,
    SKILL_ROOTS,
    USER,
    Rejected,
    Root,
    find_skills,
    inside,
    list_files,
    locate,
    open_directory,
    open_root,
    read_config,
    split_path,
    withered,
)
from probebox.skills.audit import load_rules

MAX_FINDINGS = 5000
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
LEVELS = ("critical", "high", "medium", "low")
# What a gate gets when no finding reached its level but the audit did not finish: what was not
# examined might have held one.
INCOMPLETE = EXIT_BUDGET_EXCEEDED
_TRANSPORTS = {"http": ("http",), "sse": ("sse",), "remote": ("http", "sse")}
OUTSIDE_ROOTS = "<project outside the scanned roots>"
_TOKEN = re.compile(r"[0-9a-f]{16}\Z")
_reasons = {"limit": "too-large", "special": "linked-or-special-file", "missing": "absent", "link": "link",
            "escape": "replaced", "not-a-directory": "not-a-directory"}
LIMITATIONS = (
    "Static clues and capability inferences say nothing about intent, and nothing about what a model would do.",
    "A capability comes from the name of a known server package, or from tool names of a server that was probed; "
    "a server outside the package table is counted as a gap, never as harmless. That the client starts a local "
    "program or connects out is stated about the client, and is not counted as a capability of the agent.",
    "Only servers of the same client are combined with an instruction file, and only those presented together in "
    "one situation: a server kept for one project is never combined with a server kept for another.",
    "Hook definitions, permission settings and other non-MCP options in client settings files are not analyzed.",
    "Locations are well-known defaults. No environment variable that moves a client's configuration is honoured "
    "(CODEX_HOME, CLAUDE_CONFIG_DIR, XDG_CONFIG_HOME and the like), nor enterprise-managed settings, nor servers "
    "given on a command line or inside VS Code and Cursor settings.json.",
    "Project assets are read from the working directory and from --root only; parent directories are not searched.",
    "A root is reached without following a link, and a root that cannot be reached that way is not read.",
    "Remote servers are contacted only with --probe-tools, each approved by the endpoint it names, and only over "
    "HTTP; stdio servers are never started and no tool is called. No redirect is followed. For the older SSE "
    "transport the server names where messages are posted, which must be on the approved origin. A probed "
    "server's tool descriptions are not recorded.",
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
    probe_tools: tuple[str, ...] = ()  # Remote servers the operator approves contacting, as id@token.


class DiscoveryError(ValueError):
    """The request cannot be carried out as asked."""


@dataclass
class _State:
    home_status: str  # "read", "withheld" (--no-home) or "unavailable".
    clients: frozenset[str]
    roots: list[Root]
    sources: list[dict[str, Any]] = field(default_factory=list)
    servers: list[dict[str, Any]] = field(default_factory=list)
    connections: dict[str, dict[str, Any]] = field(default_factory=dict)  # Never reported.
    local_projects: dict[str, str] = field(default_factory=dict)  # Server id -> its project's path, as written.
    projects: dict[str, str] = field(default_factory=dict)  # Such a path -> the label it is reported under.
    assets: list[dict[str, Any]] = field(default_factory=list)
    kept: dict[str, list[dict[str, Any]]] = field(default_factory=lambda: {level: [] for level in LEVELS})
    totals: Counter = field(default_factory=Counter)  # Every finding produced, by severity.
    by_source: Counter = field(default_factory=Counter)  # The same, by source.
    not_scanned: list[dict[str, str]] = field(default_factory=list)
    rules: dict = field(default_factory=dict)
    ids: set[str] = field(default_factory=set)
    incomplete: bool = False  # Budget or size limit prevented evaluating some input.
    findings_truncated: bool = False  # Every finding was counted, but display list hit MAX_FINDINGS.

    @property
    def authorized_projects(self) -> dict[str, str]:
        return {root.key: root.label for root in self.roots if root.scope == PROJECT and root.problem is None}

    def add_findings(self, items: Iterable[dict[str, Any]]) -> None:
        """Count every finding, and keep the most severe ones when there are more than a report
        holds. Streams items incrementally so callers never need to materialize an unbounded list.
        Dropping a lower-severity finding from display never changes the counts a gate decides on."""
        held = sum(len(bucket) for bucket in self.kept.values())
        for item in items:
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
        """How many of the findings produced the report does not hold."""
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
    approved = _approvals(options.probe_tools)
    home_path = sanitize.home_of()  # Looked at even when withheld: a root must not lead back to it.
    home = None if options.no_home else home_path
    projects = _project_roots(options, home_path)
    home_status, home_root = _home_root(home)
    state = _State(home_status, frozenset(options.clients), ([home_root] if home_root else []) + projects)
    started = datetime.now(UTC)
    _collect_servers(state)
    if approved:
        asyncio.run(_probe(state, approved))
    state.rules = load_rules()
    _collect_instructions(state)
    state.add_findings(
        item.model_dump(exclude_none=True)
        for item in cross_asset.iter_compose(state.assets, state.servers, state.local_projects,
                                             state.authorized_projects))
    for asset in state.assets:
        asset.pop("_root", None)
    for server in state.servers:
        server.pop("_identity_key", None)
    return _report(state, options, list(approved), started)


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
    """What the home directory itself is, wherever its path leads. Only the directory's own
    identity is looked at, never anything below it, and in the exact same representation used by
    ``OpenedDir.identity`` on every platform."""
    return None if path is None else path_identity(path)


def _project_roots(options: Options, home: str | None) -> list[Root]:
    """The working directory and the explicit roots, each opened once and remembered by what it is.

    With ``--no-home`` a root that is the home directory, below it, or reaches it through another
    path is refused before opening anything inside HOME, and HOME's identity is excluded from every
    subsequent descent. Duplicate roots resolving to the same directory identity are collapsed.
    """
    directory = options.directory or os.getcwd()
    wanted = [(CWD_LABEL, os.path.abspath(directory))]
    for raw in options.roots:
        if not raw.strip():
            raise DiscoveryError("--root needs a directory")
        path = os.path.abspath(os.path.expanduser(raw))
        wanted.append((path, path))
    home_identity = _identity_of(home) if options.no_home else None
    exclude = home_identity if options.no_home else None
    roots: list[Root] = []
    seen_identities: set[tuple[int, int]] = set()
    for label, path in wanted:
        if options.no_home and home is not None and inside(path, home):
            raise DiscoveryError("--no-home refuses a project root that is the home directory or below it: "
                                 f"'{label}'. Its project files are the user's own configuration.")
        candidate = Root(label, path, PROJECT, exclude=exclude)
        try:
            with open_root(candidate) as (_, identities):
                root = replace(candidate, identity=identities[-1])
        except Rejected as error:
            if error.reason == "home-withheld":
                raise DiscoveryError("--no-home refuses a project root that is the home directory or below it: "
                                     f"'{label}'. Its project files are the user's own configuration.") from None
            hint = _plain_hint(path) if error.reason == "link" else ""
            raise DiscoveryError(f"project root '{label}' is not a directory that can be read: {error.reason}. "
                                 f"A root is reached without following a link; give its plain path{hint}.") from None
        if options.no_home and home_identity is not None and home_identity in identities:
            raise DiscoveryError("--no-home refuses a project root that is the home directory or below it: "
                                 f"'{label}'. Its project files are the user's own configuration.")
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


def reason_of(kind: str) -> str:
    """Why a listed entry is not read as an instruction file; empty when it is one."""
    return {FILE: "", LINK: "link"}.get(kind, "not-a-regular-file")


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


def _resolve(value: Any) -> tuple[str | None, list[str]]:
    """Replace variable references with values from this process's environment; no ``.env`` is loaded."""
    return sanitize.resolve_references(value, os.environ)


def _resolved(connection: dict[str, Any]) -> tuple[str | None, dict[str, str], list[str]]:
    """The endpoint and the headers to send, with every variable filled in, or what is missing."""
    url, absent = _resolve(connection.get("url"))
    headers: dict[str, str] = {}
    for key, value in connection.get("headers", {}).items():
        value, missing = _resolve(value)
        absent.extend(missing)
        if value is not None:
            headers[str(key)] = value
    return url, headers, sorted(set(absent))


_ROUTING_HEADERS = frozenset({"host", "x-forwarded-host", "forwarded", "proxy-authorization"})


def _headers_problem(headers: dict[str, Any]) -> str | None:
    """Refuse headers that alter virtual-host or proxy routing or carry control characters."""
    for name, value in headers.items():
        text_name = str(name)
        if text_name.strip().lower() in _ROUTING_HEADERS:
            return "routing-header-refused"
        if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in text_name):
            return "routing-header-refused"
        if isinstance(value, str) and any(ch in "\r\n\0" for ch in value):
            return "routing-header-refused"
    return None


def _url_problem(url: str) -> str | None:
    """Why a resolved URL is not something the probe will send a request to."""
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname, parts.port
        parsed = httpx2.URL(url)
    except (ValueError, httpx2.InvalidURL):
        return "url-not-usable"
    if (parts.scheme.lower() not in ("http", "https") or not host or not parsed.host or parts.fragment
            or len(url) > 4096 or any(ord(character) < 0x20 or ord(character) == 0x7f for character in url)):
        return "url-not-usable"
    return None


def _template_skeleton(template: str) -> tuple[str, list[str]] | None:
    """Bind a templated value by replacing each variable reference with an indexed slot and
    capturing exact referenced names, refusing templates whose static literal text is secret-like."""
    refs: list[str] = []

    def _slot(match: re.Match[str]) -> str:
        named = sanitize._named(match)
        if named is None:
            return match.group(0)
        idx = len(refs)
        refs.append(named[1])
        return f"${{#{idx}}}"

    skeleton = sanitize._REFERENCE.sub(_slot, template)
    static_text = sanitize._REFERENCE.sub(" ", template).strip()
    if static_text and sanitize.secret_like(static_text):
        return None
    return skeleton, refs


# Names that say the value is a signature, which is a credential although none of the words the
# sanitized model knows as credential names is in them.
_SIGNATURE_POSITION = re.compile(r"signature|^sig$", re.I)


def _is_credential_position(name: str) -> bool:
    """Whether a header or query parameter carries a credential, judged by its name alone."""
    return bool(sanitize._SECRET_OPTION.search(name) or servers._is_credential_named(name)
                or _SIGNATURE_POSITION.search(name))


def _bind_header(name: str, template: Any, value: Any) -> tuple[Any, ...] | None:
    """Bind one header into approval material without hashing plain secrets.

    - A credential position (judged by its name) binds where its value comes from. A template
      (e.g. ``Authorization: Bearer ${API_TOKEN}``) binds its skeleton and exact variable
      references, so rotating a secret keeps the approval valid while altering the template or
      swapping variables invalidates it. A literal binds only its class (``inline-secret``).
    - Any other header is routing, and binds the value that will be sent, whether it is written
      literally (``X-Tenant: prod``) or through a template (``X-Tenant: ${TENANT}``).
    - A routing value that is secret-like cannot be told for routing or for a credential. It is
      refused (``None``) rather than hashed into a public token or ignored.
    """
    if not isinstance(template, str):
        return None
    low_name = name.lower()
    if _is_credential_position(name):
        if sanitize._REFERENCE.search(template):
            bound = _template_skeleton(template)
            return None if bound is None else (low_name, "reference", *bound)
        return (low_name, "inline-secret")
    if not isinstance(value, str) or sanitize.secret_like(value):
        return None
    return (low_name, "literal", value)


def _bind_query(raw_url: str, parsed: httpx2.URL) -> list[tuple[Any, ...]] | None:
    """Bind URL query parameters separately from the URL path, each as the client will send it.

    A query name keeps its case, because servers differ in whether they read two spellings of one
    name alike. A credential position (judged by its name) binds where its value comes from, never
    the value: a template binds its skeleton and variable names, a literal its class. Any other
    parameter is routing and binds its exact text, whether written literally or through a
    template. A routing value that is secret-like cannot be told for routing or for a credential,
    and refuses the token (``None``).
    """
    templates: dict[str, list[str]] = {}
    raw_query = urlsplit(raw_url).query if isinstance(raw_url, str) else ""
    for component in raw_query.split("&"):
        name, _, value = component.partition("=")
        templates.setdefault(name, []).append(value)
    consumed: dict[str, int] = {}
    bindings: list[tuple[Any, ...]] = []
    for component in parsed.query.decode("ascii", "replace").split("&"):
        if not component:
            continue
        raw_name, _, raw_value = component.partition("=")
        name = unquote_plus(raw_name)
        if not _is_credential_position(name):
            if sanitize.secret_like(unquote_plus(raw_value)) or sanitize.secret_like(raw_value):
                return None
            bindings.append(("routing", component))
            continue
        index = consumed.get(raw_name, 0)
        consumed[raw_name] = index + 1
        offered = templates.get(raw_name, [])
        template = offered[index] if index < len(offered) else None
        if template is not None and sanitize._REFERENCE.search(template):
            bound = _template_skeleton(template)
            if bound is None:
                return None
            bindings.append((name, "reference", *bound))
        else:
            bindings.append((name, "inline-secret"))
    return bindings


def approval_token(transports: tuple[str, ...], url: str, connection: dict[str, Any]) -> str | None:
    """What the operator approves for one remote server: a digest of where the request goes and of
    what travels with it, canonicalized with the actual HTTP client (``httpx2.URL``).

    Bound are the transports tried, the canonical scheme, host, port, raw path (strictly excluding
    the query string), the query parameters and the headers. A credential position binds where its
    value comes from (template skeleton + variable names, or class-only for a literal); everything
    else is routing and binds the value that will be sent, written literally or through a
    template. A routing value that is secret-like is refused, since it cannot be told for a
    credential.
    """
    try:
        parsed = httpx2.URL(url)
        parts = urlsplit(url)
        host = parsed.host
        port = parsed.port
    except (ValueError, httpx2.InvalidURL):
        return None
    if not host:
        return None
    if _headers_problem(connection.get("headers") or {}):
        return None
    # ``httpx2.URL.raw_path`` includes ``?query``; strip query so secret query values never enter path.
    raw_path_only = parsed.raw_path.split(b"?", 1)[0].decode("ascii", "replace")
    query_binding = _bind_query(str(connection.get("url") or ""), parsed)
    if query_binding is None:
        return None
    headers_binding: list[tuple[Any, ...]] = []
    for name, template in sorted((connection.get("headers") or {}).items(), key=lambda item: str(item[0]).lower()):
        bound = _bind_header(str(name), template, _resolve(template)[0])
        if bound is None:
            return None
        headers_binding.append(bound)
    material = {
        "transports": list(transports),
        "scheme": parsed.scheme.lower(),
        "host": host.lower(),
        "port": port or (443 if parsed.scheme.lower() == "https" else 80),
        "path": raw_path_only,
        "has_userinfo": parts.username is not None or parts.password is not None,
        "query": query_binding,
        "headers": headers_binding,
        "url_references": sanitize.raw_references(str(connection.get("url") or "")),
    }
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()[:16]


def _describe_probe(view: dict[str, Any], connection: dict[str, Any]) -> None:
    """Say in the listing whether and how a remote server could be probed, and with what approval."""
    transports = _TRANSPORTS.get(str(connection.get("transport")), ())
    if not transports:
        return
    if _headers_problem(connection.get("headers") or {}):
        return
    url, _, absent = _resolved(connection)
    if url is not None and (view.get("url") or {}).get("references"):
        # Where the variables send it, shown as any address is: origin and an ordinary path.
        view["url"]["resolved"] = sanitize.sanitize_url(url)
    if url is None or absent or _url_problem(url):
        return
    token = approval_token(transports, url, connection)
    if token is not None:
        view["probe_token"] = token
        view["probe_transports"] = list(transports)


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
        result = await probe.probe_remote(transports, url, headers)
        view["probed"] = {key: result.get(key) for key in (
            "status", "reason", "server_name", "server_version", "protocol_version", "tool_count", "truncated",
            "budget_exhausted")}
        if (result.get("truncated") or result.get("budget_exhausted")
                or result.get("reason") in ("response-too-large", "timeout")):
            state.incomplete = True
        if result["status"] != "ok":
            continue
        view["tools"] = result["tools"]
        basis = dict(view.get("capability_basis") or {})
        for capability, reason in result["capability_basis"].items():
            basis.setdefault(capability, reason)
        view["capability_basis"] = basis
        view["capabilities"] = [item for item in servers.CAPABILITIES if item in basis]
        view["basis_kind"] = "tools"


def _collect_servers(state: _State) -> None:
    for source, root in _sources(state, MCP_CONFIGS):
        label = sanitize.label_path(root.label, *source.parts)
        try:
            data = read_config(root, source.parts)
        except Rejected as error:
            if error.reason == "too-large":
                state.incomplete = True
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
                                    source=label, home=_home_path(state), index=index)
            # The same name may be configured twice, in two files; each is its own server.
            view["id"] = state.unique(view["id"])
            view["root"] = root.label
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
        active = [view for view in views if view.get("enabled") is not False]
        state.servers.extend(views)
        state.add_findings(
            item.model_dump(exclude_none=True)
            for view in views
            for item in servers.config_findings(view)
        )
        if source.scope == PROJECT and active:
            state.add_findings([
                servers.project_scoped(label, source.client, [view["name"] for view in active]).model_dump(
                    exclude_none=True
                )
            ])
        state.sources.append(_record(source, root, "found", "", len(views)))


def _home_path(state: _State) -> str | None:
    return next((root.path for root in state.roots if root.scope == USER), None)


def _collect_instructions(state: _State) -> None:
    for source, root in _sources(state, SKILL_ROOTS):
        _skills(state, source, root)
    for source, root in _sources(state, RULE_FILES):
        _rules(state, source, root)


def _asset_id(state: _State, kind: str, source, name: str) -> str:
    return state.unique(f"{kind}:{source.client}:{source.scope}:{name}")


def _extra(source, root: Root) -> dict[str, Any]:
    # ``_root`` is the root's path as written, for pairing with project-specific servers; it is
    # removed from the report, which shows the label instead.
    return {"client": source.client, "scope": source.scope, "root": root.label, "_root": root.key}


def _capabilities(state: _State, extra: dict[str, Any]) -> list[str]:
    """What the tools of the servers the asset is presented with can do, over every situation."""
    situations = cross_asset.contexts(extra, state.servers, state.local_projects, state.authorized_projects)
    return sorted({capability for situation in situations
                   for capability in cross_asset.capabilities_of(list(situation.servers))[0]})


def _keep(state: _State, asset: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    coverage = asset.get("coverage") or {}
    if coverage.get("incomplete") or any(
        str(reason).startswith("finding limit exceeded") for reason in coverage.get("partial", {}).values()
    ):
        state.incomplete = True  # A document or analyzer budget left part of this asset unexamined.
    state.assets.append(asset)
    state.add_findings(findings)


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


def _skill(state: _State, source, root: Root, relative: str, directory) -> None:
    """Scan one Skill from the directory it was found in, while that directory is open."""
    name = relative.rsplit("/", 1)[-1]
    asset_label = sanitize.label_path(root.label, *source.parts, *relative_path(relative).split("/"))
    extra = _extra(source, root)
    asset_id = _asset_id(state, "skill", source, sanitize.component(name))
    try:
        asset, findings = scan_skill_directory(
            directory, name, asset_label, asset_id, _capabilities(state, extra), extra, exclude=root.exclude)
    except (ValueError, OSError) as error:
        if isinstance(error, SafeFsError) and error.reason == "home-withheld":
            reason = "home-withheld"
            state.not_scanned.append({"source": asset_label, "pointer": "", "reason": reason})
            state.assets.append(unscanned(asset_id, "skill", sanitize.component(name), asset_label, reason, extra))
            return
        reason = "too-large" if (isinstance(error, SafeFsError) and error.reason == "limit") or (
            "limit exceeded" in str(error).lower() or "too many" in str(error).lower()) else safe_failure(error)
        if reason == "too-large":
            state.incomplete = True
        state.assets.append(unscanned(asset_id, "skill", sanitize.component(name), asset_label, reason, extra))
        return
    _keep(state, asset, findings)


def _rules(state: _State, source, root: Root) -> None:
    if source.pattern:
        scanned = 0
        try:
            with open_directory(root, source.parts) as directory:
                names, truncated = list_files(directory, source.pattern)
                for name in names:
                    scanned += _rule_file(state, source, root, directory, name)
        except Rejected as error:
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
        with open_directory(root, source.parts[:-1]) as directory:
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


def _rule_file(state: _State, source, root: Root, directory, name: str, label: str | None = None) -> int:
    """Scan one rule or memory file through its open directory. Returns 1 when it was scanned.

    For a file among many, anything that keeps it from being read makes it an asset that was not
    scanned; the listing already promised to look at it.
    """
    label = label if label is not None else f"{sanitize.label_path(root.label, *source.parts)}/{sanitize.component(name)}"
    extra = _extra(source, root)
    asset_id = _asset_id(state, "rule", source, sanitize.component(name))
    try:
        data = directory.read_file(name, maximum=sanitize.MAX_TEXT_BYTES)
    except SafeFsError as error:
        reason = _reasons.get(error.reason, "unsafe-or-invalid")
        if reason == "too-large":
            state.incomplete = True
        if not source.pattern:
            raise Rejected(reason) from None
        state.assets.append(unscanned(asset_id, "rule", sanitize.component(name), label, reason, extra))
        return 0
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        state.assets.append(unscanned(asset_id, "rule", sanitize.component(name), label, "not-utf8", extra))
        return 0
    asset, findings = scan_rule_text(name, text, state.rules, asset_id, label, extra)
    asset["sha256"] = hashlib.sha256(data).hexdigest()
    asset["bytes"] = len(data)
    asset["asset_capabilities"] = _capabilities(state, extra)
    _keep(state, asset, findings)
    return 1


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
            "roots": [root.label for root in state.roots],
            "clients": sorted(state.clients) if state.clients else list(CLIENTS),
            "probe_tools": approved,
        },
        "sources": state.sources,
        "mcp_servers": state.servers,
        "instruction_assets": assets,
        "findings": state.findings,
        "summary": {
            "mcp_servers": len(state.servers),
            "skills": sum(asset["kind"] == "skill" for asset in assets),
            "rule_files": sum(asset["kind"] == "rule" for asset in assets),
            # Every finding produced, whether or not the report still holds it.
            "findings": sum(state.totals.values()),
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


def exit_code(report: dict[str, Any], fail_on: str = "none") -> int:
    """0 unless a finding is at or above ``fail_on``, which makes it 1 as for every other command.

    The count is of every finding produced, not only of those the report holds. When none reached
    the level and a budget limit left part of the input unexamined (``coverage.incomplete``), the
    answer is INCOMPLETE (3) rather than 0: what was left unexamined might have held one. Display
    truncation alone (``findings_truncated`` without ``incomplete``) still evaluated and counted
    every finding, so it exits 0 when no finding reached ``fail_on``.
    """
    if fail_on == "none":
        return 0
    floor = SEVERITY_RANK[fail_on]
    if any(count for level, count in report["summary"]["findings_by_severity"].items()
           if SEVERITY_RANK[level] >= floor):
        return 1
    coverage = report["coverage"]
    return INCOMPLETE if coverage.get("incomplete", coverage.get("truncated", False)) else 0
