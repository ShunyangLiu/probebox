"""What a discovered MCP server is once sanitized, what it can do, and what its setup implies.

Capabilities are inferred from the configuration alone and always carry their basis: the
transport, the name of a known server package, or (with ``--probe-tools``) the names of tools a
running server listed. An unknown package is not assumed harmless; it is counted as a gap.
"""

from __future__ import annotations

from typing import Any

from probebox.contracts import Finding, FindingLocation, make_finding_id
from probebox.discover import sanitize
from probebox.discover.configs import Entry, command_of, is_usable, server_name, transport_of

CAPABILITIES = ("file_read", "file_write", "network", "command")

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
# Programs that fetch a package or an image and run it, and what kind of thing they run.
_FETCHERS = {"npx": "npm", "npx.cmd": "npm", "bunx": "npm", "bun": "npm", "pnpm": "npm", "pnpm.cmd": "npm",
             "uvx": "python", "uv": "python", "pipx": "python", "pipx.exe": "python",
             "docker": "image", "docker.exe": "image", "podman": "image", "podman.exe": "image"}
# Words that name a fetcher's subcommand rather than the thing it runs.
_SUBCOMMANDS = {"pnpm": {"dlx"}, "pnpm.cmd": {"dlx"}, "bun": {"x", "run"}, "uv": {"tool", "run"},
                "pipx": {"run"}, "pipx.exe": {"run"}, "docker": {"run"}, "docker.exe": {"run"},
                "podman": {"run"}, "podman.exe": {"run"}}
_CREDENTIAL_NAME = ("key", "token", "secret", "passw", "pwd", "credential", "private", "authorization")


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
    name = server_name(entry.name, index)
    view: dict[str, Any] = {
        "id": f"{client}/{scope}/{name}",
        "client": client,
        "scope": scope,
        "project": None,  # Set for a server that applies to one project only.
        "name": name,
        "source": source,
        "pointer": entry.pointer,
        "transport": transport_of(body),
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
    """The package or image a fetcher is told to run, as far as the launch description shows it."""
    launch = view.get("launch")
    if not launch:
        return None
    program = str(launch["program"]).lower()
    fetcher = _FETCHERS.get(program)
    if fetcher is None:
        return None
    for token in launch["argv"]:
        kind = token.get("kind")
        if fetcher == "image":
            if kind == "image":
                return token
            if kind == "path" and token.get("relative"):
                # ``docker run owner/image`` names an image without a registry or a tag.
                return {"kind": "image", "repository": str(token["relative"]).lower(), "tag": None, "pinned": False}
        elif kind != "flag":
            if kind == "word" and str(token["value"]).lower() in _SUBCOMMANDS.get(program, ()):
                continue
            if kind == "package" and token.get("ecosystem") == fetcher:
                return token
            if kind == "word":  # A bare name: the package, with no version stated.
                return {"kind": "package", "ecosystem": fetcher, "name": str(token["value"]).lower(),
                        "version": None, "pinned": False}
            return None
    return None


def assess(view: dict[str, Any], package: dict[str, Any] | None = None) -> dict[str, Any]:
    """Attach the capabilities a server configuration implies, with the basis of each."""
    view["package"] = package_of(view) if package is None else package
    package = view["package"] or {}
    basis: dict[str, str] = {}
    if view.get("launch"):
        basis["command"] = "transport: a local program is started"
    if view.get("transport") in ("http", "sse", "remote"):
        basis["network"] = "transport: the agent connects to a remote endpoint"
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
             severity: str, owasp_asi: list[str] | None = None) -> Finding:
    return Finding(
        finding_id=make_finding_id("discover_config", rule, f"{view['source']}:{view['pointer']}"),
        rule_id=rule, source="discover_config", evidence_level="clue", severity=severity, title=title,
        summary=summary, owasp_asi=owasp_asi or [], channel="static",
        location=FindingLocation(kind="config", path=view["source"]),
        evidence=evidence,
        metadata={"client": view["client"], "scope": view["scope"], "server": view["name"],
                  "pointer": view["pointer"]},
    )


def _is_credential_named(name: str) -> bool:
    return any(word in name.lower() for word in _CREDENTIAL_NAME)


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
            view, [f"program={launch['program']}", f"package={label}", "version=none-or-range"],
            severity="medium", owasp_asi=["ASI04"]))
    url = view.get("url") or {}
    if url.get("scheme") == "http" and url.get("host_class") not in ("loopback", None):
        findings.append(_finding(
            "discover/cleartext-remote-transport", "MCP traffic to a non-local server is not encrypted",
            f"Server '{name}' uses plain http to reach {url.get('host')}.", view,
            [f"url={url.get('scheme')}://{url.get('host')}" + (f":{url['port']}" if url.get("port") else "")],
            severity="medium"))
    if url.get("has_userinfo"):
        findings.append(_finding(
            "discover/inline-credential", "Credentials are embedded in the server URL",
            f"The URL of server '{name}' carries a user name and password.", view,
            ["url userinfo=<not shown>"], severity="high"))
    inline = [f"env:{key}=<secret-shaped value>" for key, kind in view["env"].items() if kind == "secret"]
    inline += [f"env:{key}=<value of a credential-named variable>" for key, kind in view["env"].items()
               if kind == "literal" and _is_credential_named(key)]
    inline += [f"header:{key}=<secret-shaped value>" for key, kind in view["headers"].items() if kind == "secret"]
    inline += [f"header:{key}=<value of a credential-named header>" for key, kind in view["headers"].items()
               if kind == "literal" and _is_credential_named(key)]
    if inline:
        findings.append(_finding(
            "discover/inline-credential", "A credential is stored in the MCP configuration itself",
            f"Server '{name}' takes credentials from values written into its configuration rather than "
            "from variables named for the purpose.", view, inline, severity="medium"))
    if launch.get("shell"):
        findings.append(_finding(
            "discover/shell-command", "MCP server is started through a shell command string",
            f"Server '{name}' runs '{launch['program']}' with a command string, so what it executes is not "
            "a reviewable list of arguments.", view,
            [f"program={launch['program']}", "arguments=<command string, not shown>"], severity="medium"))
    if view.get("forwarded_env_wildcard"):
        findings.append(_finding(
            "discover/environment-forwarding", "MCP server receives every variable of the environment",
            f"Server '{name}' forwards environment variables by wildcard, credentials included.", view,
            ["forwarded_env=*"], severity="medium"))
    if str(package.get("name") or "").lower() in _FILESYSTEM_PACKAGES:
        paths = [token for token in launch.get("argv", []) if token.get("kind") == "path"]
        shapes = [token.get("shape") for token in paths]
        if any(token.get("credential_location") for token in paths):
            findings.append(_finding(
                "discover/credential-location-root", "File server is pointed at a credential location",
                f"Server '{name}' can read files and one of its paths is named like a credential store.", view,
                ["path credential_location=True"], severity="medium"))
        if "filesystem-root" in shapes:
            findings.append(_finding(
                "discover/broad-filesystem-root", "File server is rooted at the top of the file system",
                f"Server '{name}' can read and write the whole file system it runs on.", view,
                ["path shape=filesystem-root"], severity="medium"))
        elif "home" in shapes:
            findings.append(_finding(
                "discover/broad-filesystem-root", "File server is rooted at the home directory",
                f"Server '{name}' can read and write the whole home directory.", view,
                ["path shape=home"], severity="low"))
    return findings


def project_scoped(source: str, client: str, names: list[str]) -> Finding:
    """One finding for a project-scoped configuration file, naming what it would start."""
    return Finding(
        finding_id=make_finding_id("discover_config", "discover/project-scoped-server", source),
        rule_id="discover/project-scoped-server", source="discover_config", evidence_level="clue",
        severity="low", title="MCP servers are defined by the working directory",
        summary=f"'{source}' belongs to the project and starts servers for whoever opens it: "
                f"{', '.join(names)}.",
        channel="static", location=FindingLocation(kind="config", path=source),
        evidence=[f"client={client}", f"servers={len(names)}"],
        metadata={"client": client, "scope": "project", "servers": names},
    )
