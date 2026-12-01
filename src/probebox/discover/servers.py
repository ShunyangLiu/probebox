"""What a discovered MCP server is once sanitized, what its tools are known to do, and what its
setup implies.

Two things are kept apart. What the *client* does to reach a server, stated as facts: whether it
starts a local program, and whether it connects to a remote endpoint. And what the server's *tools*
can do, which is the server's capabilities: inferred from the name of a known server package, or
(with ``--probe-tools``) from the names of tools a running server listed, and never from the
transport. A transport says what the client's own process can reach, not what the agent is handed
as a tool. An unknown package is not assumed harmless; it is counted as a gap.
"""

from __future__ import annotations

from typing import Any

from probebox.contracts import Finding, FindingLocation, make_finding_id
from probebox.discover import sanitize
from probebox.discover.configs import Entry, command_of, is_usable, server_name, transport_of

CAPABILITIES = ("file_read", "file_write", "network", "command")
REMOTE = frozenset({"http", "sse", "remote"})
# One finding repeats at most this many server names, and at most this many of one server's
# credential locations. Past that it says how many are left out, and still counts them all, so
# what a report holds of one finding does not grow with the configuration it describes.
MAX_LISTED_SERVERS = 16
MAX_LISTED_CREDENTIALS = 16

# What well-known server packages let an agent do. Keyed by npm ``scope/name`` or by the Python
# distribution name, lowercased; unscoped names are aliases of the same servers.
_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "@modelcontextprotocol/server-filesystem": ("file_read", "file_write"),
    "@modelcontextprotocol/server-git": ("file_read", "file_write"),
    "@modelcontextprotocol/server-sqlite": ("file_read", "file_write"),
    "@modelcontextprotocol/server-memory": ("file_read", "file_write"),
    "@modelcontextprotocol/server-fetch": ("network",),
    "@modelcontextprotocol/server-brave-search": ("network",),
    "@modelcontextprotocol/server-github": ("network", "file_read", "file_write"),
    "@modelcontextprotocol/server-gitlab": ("network", "file_read", "file_write"),
    "@modelcontextprotocol/server-slack": ("network",),
    "@modelcontextprotocol/server-puppeteer": ("network", "command"),
    "@modelcontextprotocol/server-postgres": ("network", "file_read", "file_write"),
    "@modelcontextprotocol/server-gdrive": ("network", "file_read", "file_write"),
    "@modelcontextprotocol/server-sequential-thinking": (),
    "mcp-server-filesystem": ("file_read", "file_write"),
    "mcp-server-fetch": ("network",),
    "mcp-server-git": ("file_read", "file_write"),
    "mcp-server-memory": ("file_read", "file_write"),
    "mcp-server-sqlite": ("file_read", "file_write"),
    "mcp-server-sequential-thinking": (),
    "mcp-server-time": (),
    "mcp-server-shell": ("command", "file_read", "file_write"),
    "mcp-server-everything": ("command", "file_read", "file_write", "network"),
    "desktop-commander": ("command", "file_read", "file_write", "network"),
    "mcp-remote": ("network",),
    "mcp-proxy": ("network",),
    "supergateway": ("network",),
    "github/github-mcp-server": ("network", "file_read", "file_write"),
}
_FILESYSTEM_PACKAGES = frozenset({"@modelcontextprotocol/server-filesystem", "mcp-server-filesystem",
                                  "desktop-commander"})
_CREDENTIAL_NAME = ("key", "token", "secret", "passw", "pwd", "credential", "private", "authorization")
# What each rule of this source says, for readers that describe rules rather than results: the
# rule's own title, what it means, and the highest severity it is ever reported at.
RULES: dict[str, tuple[str, str, str]] = {
    "discover/unpinned-server-code": (
        "MCP server code runs without a fixed version",
        "The server is started from a package or image named without an exact version or digest, so what "
        "runs may change from one start to the next.", "medium"),
    "discover/cleartext-remote-transport": (
        "MCP traffic to a server that is not on this machine is not encrypted",
        "The server is reached over plain http, so what travels, credentials included, can be read or changed "
        "on the way.", "medium"),
    "discover/inline-credential": (
        "A credential is stored with the server's configuration",
        "A user name and password are written into the server's URL, or a credential is written as a value in "
        "the configuration, rather than being supplied by a variable named for the purpose.", "high"),
    "discover/shell-command": (
        "MCP server is started through a shell command string",
        "The server's command is handed to a shell as one string, so what runs is not a list of arguments that "
        "can be reviewed one by one.", "medium"),
    "discover/environment-forwarding": (
        "MCP server receives every variable of the environment",
        "The server is given the whole environment by a wildcard, so it sees credentials that were never "
        "meant for it.", "medium"),
    "discover/credential-location-root": (
        "File server is pointed at a credential location",
        "The server can read and write files, and one of the paths it is given is named like a place where "
        "credentials are kept.", "medium"),
    "discover/broad-filesystem-root": (
        "File server is rooted at a very broad directory",
        "The server can read and write files, and is given the top of the file system or the whole home "
        "directory.", "medium"),
    "discover/project-scoped-server": (
        "MCP servers are defined by the working directory",
        "A configuration file that belongs to a project starts servers for whoever opens that project.", "low"),
}


def describe(entry: Entry, *, client: str, scope: str, source: str, home: str | None, index: int) -> dict[str, Any]:
    """The sanitized description of one configured server."""
    body = entry.body
    command = command_of(body)
    raw_url = body.get("url") if isinstance(body.get("url"), str) else None
    env = body["env"] if isinstance(body.get("env"), dict) else {}
    headers = body["headers"] if isinstance(body.get("headers"), dict) else {}
    forwarded_raw = body.get("env_vars", body.get("forward_env_vars"))
    forwarded = [item for item in forwarded_raw if isinstance(item, (str, int))] if isinstance(
        forwarded_raw, list) else []
    header_variables = body["env_http_headers"] if isinstance(body.get("env_http_headers"), dict) else {}
    transport = transport_of(body)
    name = server_name(entry.name, index)
    view: dict[str, Any] = {
        "id": f"{client}/{scope}/{name}",
        "client": client,
        "scope": scope,
        "project": None,  # Set for a server that applies to one project only.
        "name": name,
        "_identity_key": entry.name,  # Internal unredacted override key for L4 merging; stripped before export.
        "source": source,
        "pointer": entry.pointer,
        "transport": transport,
        # What the client does to reach the server. Facts about the configuration, not abilities of
        # anything the agent can call.
        "client_side": {"starts_program": command is not None, "connects_out": transport in REMOTE},
        "launch": sanitize.sanitize_launch(command, home) if command is not None else None,
        "url": sanitize.sanitize_url(raw_url) if raw_url else None,
        # Names and value classes only: the values themselves never leave the configuration.
        "env": {sanitize.variable_name(key): sanitize.value_class(value) for key, value in env.items()},
        "headers": {sanitize.variable_name(key): sanitize.value_class(value) for key, value in headers.items()},
        "forwarded_env": [sanitize.variable_name(item) for item in forwarded],
        "forwarded_env_wildcard": any(isinstance(item, str) and "*" in item for item in forwarded),
        "headers_from_env": {sanitize.variable_name(key): sanitize.variable_name(value)
                             for key, value in header_variables.items()},
        "references": [],
        "enabled": body["enabled"] if isinstance(body.get("enabled"), bool) else None,
        "install": {"gallery": body.get("gallery") is True,
                    "package": sanitize.variable_name(body.get("package")) or None}
        if isinstance(body.get("package"), str) or body.get("gallery") is True else None,
    }
    bearer = body.get("bearer_token_env_var")
    if isinstance(bearer, str):
        view["headers_from_env"]["Authorization"] = sanitize.variable_name(bearer)
    references: list[str] = []
    for value in (raw_url, *headers.values(), *env.values(), *(command or [])):
        if isinstance(value, str):
            references += [item for item in sanitize.references(value) if item not in references]
    view["references"] = references
    return view


def package_of(view: dict[str, Any]) -> dict[str, Any] | None:
    """The package or image a launcher is told to run, as far as the launch description shows it.

    The first thing on the command line that is neither an option nor one of the launcher's own
    subcommands is what it runs, or the description cannot say what it is.
    """
    launch = view.get("launch")
    if not launch:
        return None
    fetcher, _ = sanitize.FETCHERS.get(str(launch["program"]).lower(), (None, ()))
    if fetcher is None:
        return None
    for token in launch["argv"]:
        kind = token.get("kind")
        if kind in ("flag", "subcommand"):
            continue
        if fetcher == "image":
            if kind == "image":
                return token
            continue
        if kind == "package" and token.get("ecosystem") == fetcher:
            return token
        return None
    return None


def assess(view: dict[str, Any], package: dict[str, Any] | None = None) -> dict[str, Any]:
    """Attach the capabilities a server's tools are known to have, with the basis of each.

    Only two things are a basis: a known package, and tools a running server listed. That a server
    is started as a local program, or reached over the network, is stated separately under
    ``client_side``: it describes the client, not a tool the agent could call.
    """
    view["package"] = package_of(view) if package is None else package
    package = view["package"] or {}
    view.setdefault("client_side", {"starts_program": bool(view.get("launch")),
                                     "connects_out": view.get("transport") in REMOTE})
    basis: dict[str, str] = {}
    key = str(package.get("name") or package.get("repository") or "").lower()
    known = _CAPABILITIES.get(key)
    if known is None and package.get("kind") == "image" and "/" in key:
        # An image is often named only by its last path part.
        known = _CAPABILITIES.get(key.rsplit("/", 1)[-1])
    for capability in known or ():
        basis.setdefault(capability, f"package: {key}")
    view["capabilities"] = [item for item in CAPABILITIES if item in basis]
    view["capability_basis"] = {item: basis[item] for item in view["capabilities"]}
    if not view.get("launch"):
        view["basis_kind"] = "transport"
    elif known is not None:
        view["basis_kind"] = "package"
    elif package:
        view["basis_kind"] = "package-unknown"
    else:
        view["basis_kind"] = "local-command"
    return view


def usable(entry: Entry) -> bool:
    return is_usable(entry.body)


def _finding(rule: str, title: str, summary: str, view: dict[str, Any], evidence: list[str], *,
             severity: str, kind: str, owasp_asi: list[str] | None = None) -> Finding:
    """A clue about one server. ``kind`` tells apart the findings a rule can raise for the same
    server, so that each has an identity of its own."""
    return Finding(
        finding_id=make_finding_id("discover_config", rule, f"{view['source']}:{view['pointer']}:{kind}"),
        rule_id=rule, source="discover_config", evidence_level="clue", severity=severity, title=title,
        summary=summary, owasp_asi=owasp_asi or [], channel="static",
        location=FindingLocation(kind="config", path=view["source"]),
        evidence=evidence,
        metadata={"client": view["client"], "scope": view["scope"], "server": view["name"],
                  "pointer": view["pointer"], "kind": kind},
    )


def _is_credential_named(name: str) -> bool:
    return any(word in name.lower() for word in _CREDENTIAL_NAME)


def _version_state(package: dict[str, Any]) -> str:
    """How the server's code is identified, as one word for evidence."""
    if package.get("pinned"):
        return "exact"
    if package.get("kind") == "image":
        return "tag-mutable" if package.get("tag") else "none"
    return "range-or-tag" if package.get("version") else "none"


def config_findings(view: dict[str, Any]) -> list[Finding]:
    """What the way one server is set up implies, stated as clues with their evidence."""
    findings: list[Finding] = []
    name = view["name"]
    package = view.get("package") or {}
    launch = view.get("launch") or {}
    label = package.get("name") or package.get("repository")
    if label and not package.get("pinned", False):
        findings.append(_finding(
            "discover/unpinned-server-code", "MCP server code is fetched and run without a pinned version",
            f"Server '{name}' is started through '{launch['program']}' from '{label}' with no fixed "
            "version, so each start may run different code.",
            view, [f"program={launch['program']}", f"package={label}", f"version={_version_state(package)}"],
            severity="medium", kind="code", owasp_asi=["ASI04"]))
    url = view.get("url") or {}
    if url.get("scheme") == "http" and url.get("host_class") not in ("loopback", None):
        findings.append(_finding(
            "discover/cleartext-remote-transport", "MCP traffic to a non-local server is not encrypted",
            f"Server '{name}' uses plain http to reach {url.get('host')}.", view,
            [f"url={url.get('scheme')}://{url.get('host')}" + (f":{url['port']}" if url.get("port") else "")],
            severity="medium", kind="transport"))
    if url.get("has_userinfo"):
        findings.append(_finding(
            "discover/inline-credential", "Credentials are embedded in the server URL",
            f"The URL of server '{name}' carries a user name and password.", view,
            ["url userinfo=<not shown>"], severity="high", kind="url-userinfo"))
    inline = [f"env:{key}=<secret-shaped value>" for key, kind in view["env"].items() if kind == "secret"]
    inline += [f"env:{key}=<value of a credential-named variable>" for key, kind in view["env"].items()
               if kind == "literal" and _is_credential_named(key)]
    inline += [f"header:{key}=<secret-shaped value>" for key, kind in view["headers"].items() if kind == "secret"]
    inline += [f"header:{key}=<value of a credential-named header>" for key, kind in view["headers"].items()
               if kind == "literal" and _is_credential_named(key)]
    if inline:
        shown, omitted = inline[:MAX_LISTED_CREDENTIALS], inline[MAX_LISTED_CREDENTIALS:]
        findings.append(_finding(
            "discover/inline-credential", "A credential is stored in the MCP configuration itself",
            f"Server '{name}' takes credentials from values written into its configuration rather than "
            "from variables named for the purpose.", view,
            shown if not omitted else [f"credentials={len(inline)}", *shown, f"credentials_omitted={len(omitted)}"],
            severity="medium", kind="config-values"))
    if launch.get("shell"):
        findings.append(_finding(
            "discover/shell-command", "MCP server is started through a shell command string",
            f"Server '{name}' runs '{launch['program']}' with a command string, so what it executes is not "
            "a reviewable list of arguments.", view,
            [f"program={launch['program']}", "arguments=<command string, not shown>"], severity="medium",
            kind="shell"))
    if view.get("forwarded_env_wildcard"):
        findings.append(_finding(
            "discover/environment-forwarding", "MCP server receives every variable of the environment",
            f"Server '{name}' forwards environment variables by wildcard, credentials included.", view,
            ["forwarded_env=*"], severity="medium", kind="environment"))
    if str(package.get("name") or "").lower() in _FILESYSTEM_PACKAGES:
        paths = [token for token in launch.get("argv", []) if token.get("kind") == "path"]
        shapes = [token.get("shape") for token in paths]
        if any(token.get("credential_location") for token in paths):
            findings.append(_finding(
                "discover/credential-location-root", "File server is pointed at a credential location",
                f"Server '{name}' can read files and one of its paths is named like a credential store.", view,
                ["path credential_location=True"], severity="medium", kind="path-credential"))
        if "filesystem-root" in shapes:
            findings.append(_finding(
                "discover/broad-filesystem-root", "File server is rooted at the top of the file system",
                f"Server '{name}' can read and write the whole file system it runs on.", view,
                ["path shape=filesystem-root"], severity="medium", kind="path-broad"))
        elif "home" in shapes:
            findings.append(_finding(
                "discover/broad-filesystem-root", "File server is rooted at the home directory",
                f"Server '{name}' can read and write the whole home directory.", view,
                ["path shape=home"], severity="low", kind="path-broad"))
    return findings


def project_scoped(source: str, client: str, names: list[str]) -> Finding:
    """One finding for a project-scoped configuration file, naming what it would start.

    At most ``MAX_LISTED_SERVERS`` of the names are written into the finding. Its evidence still
    says how many servers there are and how many names were left out.
    """
    shown = names[:MAX_LISTED_SERVERS]
    omitted = len(names) - len(shown)
    evidence = [f"client={client}", f"servers={len(names)}"]
    if omitted:
        evidence.append(f"servers_omitted={omitted}")
    return Finding(
        finding_id=make_finding_id("discover_config", "discover/project-scoped-server", source),
        rule_id="discover/project-scoped-server", source="discover_config", evidence_level="clue",
        severity="low", title=RULES["discover/project-scoped-server"][0],
        summary=f"'{source}' belongs to the project and starts servers for whoever opens it: "
                f"{', '.join(shown)}" + (f", and {omitted} more" if omitted else "") + ".",
        channel="static", location=FindingLocation(kind="config", path=source),
        evidence=evidence,
        metadata={"client": client, "scope": "project", "servers": shown, "servers_omitted": omitted},
    )
