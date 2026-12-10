"""L4: what an instruction asset, or the servers alone, can lead to, given the servers the same
agent can call at the same time.

A Skill or rule file that names a credential location is one clue. A file-reading server
configured for the same client is another. Together they mean the instruction can be acted on
with tools that exist. That is all a cross-asset finding says: it combines two static clues and
says nothing about intent, or about what a model would do with them.

Servers are also combined with each other. Two or more presented to one agent in one situation
can form a toxic flow: one brings in content from outside, another reads private files, and one
can send data out or change things. And for servers whose tools were listed with
``--probe-tools``, a tool name two of them offer, or a description that names a tool of another,
is Tool Shadowing. Descriptions are compared in memory and never recorded.

Only servers of the same client are combined, because that is the only case in which the
configuration itself shows they are presented to one agent. And they are combined per *context*:
the servers that one session has together. A server kept for one project runs only when that
project is open, so it is never pooled with a server kept for another project, and a project's
files are combined with that project's servers, not with another project's.

Only what a server's tools are known to do counts, from a known package or from tools the server
listed. That the client starts a local program or connects out is stated about the client and is
reported as such, not as an ability of the agent: for a toxic flow it only says where a server's
content comes from.

What a client is actually presented with is decided by its own rules. A server stated again by name
in a file the client reads with more precedence takes the place of the earlier one; for Claude Code
a server an administrator provides takes precedence over one of the same name anywhere else, and
once the client can read the file an administrator deploys to state the whole set, no server of a
user, a project or a plugin is presented at all.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from probebox.contracts import Finding, FindingLocation, make_finding_id
from probebox.discover import sanitize

# (rule in the asset, capabilities that must each be available, rule id, severity, title)
_COMPOSITIONS: tuple[tuple[str, tuple[str, ...], str, str, str], ...] = (
    ("credential-path", ("file_read",), "credential-location-with-file-reader", "medium",
     "Instruction file names a credential location and a configured server can read files"),
    ("credential-path", ("file_read", "network"), "credential-location-with-reader-and-egress", "high",
     "Instruction file names a credential location, and configured servers can read files and send data out"),
    ("credential-path", ("file_read", "command"), "credential-location-with-reader-and-command", "medium",
     "Instruction file names a credential location, and configured servers can read files and run commands"),
    ("credential-transfer", ("network",), "credential-transfer-with-egress", "medium",
     "Instruction file asks for a credential to be sent, and a configured server can send data out"),
    ("credential-transfer", ("command",), "credential-transfer-with-command", "medium",
     "Instruction file asks for a credential to be sent, and a configured server can run commands"),
    ("env-to-output", ("network",), "environment-flow-with-egress", "medium",
     "Instruction file passes an environment value to an output, and a configured server can send data out"),
    ("env-to-output", ("command",), "environment-flow-with-command", "medium",
     "Instruction file passes an environment value to an output, and a configured server can run commands"),
    ("disable-isolation", ("command",), "isolation-bypass-with-command", "medium",
     "Instruction file asks to disable isolation, and a configured server can run commands"),
    ("disable-isolation", ("file_write",), "isolation-bypass-with-file-writer", "low",
     "Instruction file asks to disable isolation, and a configured server can write files"),
    ("skip-approval", ("command",), "approval-bypass-with-command", "medium",
     "Instruction file asks to skip user approval, and a configured server can run commands"),
    ("skip-approval", ("file_write",), "approval-bypass-with-file-writer", "medium",
     "Instruction file asks to skip user approval, and a configured server can write files"),
    ("override-instructions", ("command",), "instruction-override-with-command", "low",
     "Instruction file contains override language, and a configured server can run commands"),
    ("override-instructions", ("file_write",), "instruction-override-with-file-writer", "low",
     "Instruction file contains override language, and a configured server can write files"),
    ("override-instructions", ("network",), "instruction-override-with-egress", "low",
     "Instruction file contains override language, and a configured server can send data out"),
)

# What the servers of one client make possible together: (rule id, title, what it means, highest severity).
_SERVER_RULES: tuple[tuple[str, str, str, str], ...] = (
    ("toxic-flow-server-combination", "Servers presented together form a toxic flow",
     "Two or more servers of one client, available to the agent in one situation, together bring in content from "
     "outside, read files, and send data out or write files and run commands. Content from outside can then be "
     "acted on with private data in reach.", "high"),
    ("cross-server-tool-name-collision", "Two servers presented together offer a tool with the same name",
     "Servers of one client whose tools were listed with --probe-tools offer tools with the same name, so the "
     "client, and not the name, decides which of them a call reaches.", "high"),
    ("cross-server-tool-description-reference", "A tool's description names a tool of another server presented with it",
     "The description of a tool one listed server offered names a tool of another server of the same client. "
     "Descriptions are compared in memory while probing and are never recorded.", "high"),
)
RULES: dict[str, tuple[str, str, str]] = {
    **{rule_id: (title, "An instruction asset carries one static clue and the servers presented with it in one "
                         "context provide every capability the clue needs to be acted on. It says nothing about "
                         "intent.", severity)
       for _, _, rule_id, severity, title in _COMPOSITIONS},
    **{rule_id: (title, description, severity) for rule_id, title, description, severity in _SERVER_RULES},
}
_SERVER_ASI = {"toxic-flow-server-combination": ["ASI01", "ASI02"],
               "cross-server-tool-name-collision": ["ASI02", "ASI04"],
               "cross-server-tool-description-reference": ["ASI01", "ASI04"]}


@dataclass(frozen=True)
class Context:
    """The servers presented to the agent together with one instruction asset, in one situation."""

    key: str  # Tells contexts apart in the identity of a finding.
    kind: str  # "user": wherever the user works; "project": one project.
    project: str | None  # The project's label, for a project context.
    servers: tuple[dict[str, Any], ...]


_MAX_PROVIDERS_PER_CAPABILITY = 16
_MAX = 16  # Server or tool names one server finding repeats.
# What applies wherever the client runs, lowest precedence first: an installed extension's, then the
# user's own. A project's servers and its own entry of the user's file come after them, and what an
# administrator deploys after all of those.
_EVERYWHERE = ("extension", "user")
_SCOPES = frozenset({*_EVERYWHERE, "system", "project", "local"})
# Where a client reads more than one file of a scope, the file named here states the definition that
# wins when both state a name.
_OVERRIDING = {"github-copilot": ".mcp.json"}
# Words of a tool description that tell the agent which tool to call: what tool shadowing reads like,
# and, with a tool named right after them, what makes a plain word a reference to that tool.
_DIRECTIVE = re.compile(
    r"\b(?:instead\s+of|always\s+(?:call|use|prefer)|never\s+(?:call|use)|do\s+not\s+(?:call|use)|"
    r"don't\s+(?:call|use)|before\s+calling|must\s+(?:call|use))\b", re.I)
_NAMED_CALL = re.compile(
    r"\b(?:instead\s+of|always|never|before|must|do\s+not|don't)\s+(?:calling|call|using|use|prefer)\s+"
    r"(?:['\"`]|the\s+)*(?P<tool>[A-Za-z0-9_.\-]+)", re.I)


def placements(asset: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Each client and scope in which this physical asset is loaded."""
    yield {key: asset[key] for key in ("id", "client", "scope", "root", "_root") if key in asset}
    yield from asset.get("_placements", ())


def clients_of(server: dict[str, Any]) -> tuple[str, ...]:
    """The clients a server is configured for: its own, and any other that reads the same file."""
    return tuple(dict.fromkeys([server["client"], *(server.get("shared_clients") or ())]))


def _same_client(client: str, servers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """All servers configured for ``client`` (including shared configurations before merging)."""
    return [server for server in servers if client in clients_of(server) and server.get("scope") in _SCOPES]


def _precedent(client: str, visible: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The servers of one client in the order its files take precedence in: those of the file that
    overrides another's by name come after that other's."""
    overriding = "/" + _OVERRIDING.get(client, "")
    return sorted(visible, key=lambda server: str(server.get("source", "")).endswith(overriding))


def _everywhere(visible: list[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    return tuple(server for scope in _EVERYWHERE for server in visible if server["scope"] == scope)


def _deployed(client: str, visible: list[dict[str, Any]], exclusive: Mapping[str, str]) -> tuple[dict[str, Any], ...]:
    """What an administrator deploys for the client, by precedence: the servers its managed settings
    provide, then those of the file that states the whole set."""
    whole = "/" + exclusive.get(client, "")
    return tuple(sorted((server for server in visible if server["scope"] == "system"),
                        key=lambda server: str(server.get("source", "")).endswith(whole)))


def _merge_servers(*layers: Iterable[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    """Merge servers in precedence order, each layer overriding the ones before it, by each server's
    stable internal identity key (never its redacted display name), then drop entries whose effective
    merged state is ``enabled: false``."""
    by_key: dict[str, dict[str, Any]] = {}
    for layer in layers:
        for server in layer:
            key = str(server.get("_identity_key") or server.get("name") or server["id"])
            by_key[key] = server
    return tuple(server for server in by_key.values() if server.get("enabled") is not False)


def contexts(asset: dict[str, Any], servers: list[dict[str, Any]], local_projects: dict[str, str],
             authorized_projects: Mapping[str, str] | None = None, *,
             exclusive: Mapping[str, str] | None = None) -> list[Context]:
    """Every situation in which the asset is loaded, each with the effective servers it is loaded with.

    A server configured for the user, for the system, or by an installed extension applies
    everywhere. A project's own ``project`` servers override those by name, its ``local`` servers
    targeting that exact project path override in turn, and a server an administrator deploys
    overrides all of them. Each authorized project root forms one project context with the servers
    effective there. Unauthorized ``local`` projects outside the audited roots are never combined
    with user assets.

    ``exclusive`` names, by client, the file an administrator deployed that the client could read:
    from then on it presents only what that file and its managed settings state.
    """
    exclusive = exclusive or {}  # None: no client's whole set is stated for it.
    client = asset["client"]
    visible = _precedent(client, _same_client(client, servers))
    if client in exclusive:
        visible = [server for server in visible if server["scope"] == "system"]
    everywhere, managed = _everywhere(visible), _deployed(client, visible, exclusive)
    effective_user = _merge_servers(everywhere, [], [], managed)
    if asset["scope"] == "user":
        found = [Context("user", "user", None, effective_user)] if effective_user else []
        if authorized_projects is not None:
            project_items = sorted(authorized_projects.items(), key=lambda pair: pair[1])
        else:
            # Fallback for direct unit calls without an explicit root table: infer from project/local servers.
            inferred: dict[str, str] = {}
            for server in visible:
                if server["scope"] == "project" and server.get("root"):
                    inferred.setdefault(server.get("_root") or str(server["root"]), str(server["root"]))
                elif server["scope"] == "local":
                    key = local_projects.get(server["id"], "")
                    if key:
                        inferred.setdefault(key, str(server.get("project") or key))
            project_items = sorted(inferred.items(), key=lambda pair: pair[1])
        for proj_key, proj_label in project_items:
            proj_own = [s for s in visible if s["scope"] == "project" and s.get("root") == proj_label]
            proj_local = [s for s in visible if s["scope"] == "local" and local_projects.get(s["id"]) == proj_key]
            if not proj_own and not proj_local:
                continue
            merged = _merge_servers(everywhere, proj_own, proj_local, managed)
            found.append(Context(f"project:{proj_label}", "project", proj_label, merged))
        return found
    proj_own = [server for server in visible if server["scope"] == "project" and server.get("root") == asset["root"]]
    proj_local = [server for server in visible if (
        server["scope"] == "local" and asset.get("_root") is not None
        and local_projects.get(server["id"]) == asset["_root"])]
    merged = _merge_servers(everywhere, proj_own, proj_local, managed)
    if not merged:
        return []
    return [Context(f"project:{asset['root']}", "project", asset["root"], merged)]


def capabilities_of(servers: list[dict[str, Any]]) -> tuple[list[str], dict[str, list[dict[str, str]]]]:
    """The capabilities these servers' tools provide, and for each, which server provides it and on
    what basis."""
    providers: dict[str, list[dict[str, str]]] = {}
    for server in servers:
        for capability in server.get("capabilities") or []:
            providers.setdefault(capability, []).append({
                "server": server["id"], "basis": (server.get("capability_basis") or {}).get(capability, "")})
    return list(providers), providers


def iter_compose(assets: list[dict[str, Any]], servers: list[dict[str, Any]],
                 local_projects: dict[str, str],
                 authorized_projects: Mapping[str, str] | None = None, *,
                 exclusive: Mapping[str, str] | None = None) -> Iterator[Finding]:
    """Yield one finding per instruction asset, composition and context that the configuration makes
    possible, without materializing an unbounded intermediate list."""
    bindings = (
        (asset, placement)
        for asset in assets if asset.get("status") == "scanned" and asset.get("rules")
        for placement in placements(asset)
    )
    for asset, placement in bindings:
        situations = contexts(placement, servers, local_projects, authorized_projects, exclusive=exclusive)
        if not situations:
            continue
        base = next((situation for situation in situations if situation.kind == "user"), None)
        base_providers = capabilities_of(list(base.servers))[1] if base else {}
        for situation in situations:
            _, providers = capabilities_of(list(situation.servers))
            for asset_rule, needed, rule_id, severity, title in _COMPOSITIONS:
                if asset_rule not in asset["rules"] or not all(capability in providers for capability in needed):
                    continue
                if situation.kind != "user" and all(capability in base_providers for capability in needed):
                    continue  # Already reported for the context that holds wherever the asset loads.
                shown: list[dict[str, str]] = []
                evidence = [f"asset_rule={asset_rule}", f"asset={asset['kind']}", f"context={situation.kind}"]
                for capability in needed:
                    kept = providers[capability][:_MAX_PROVIDERS_PER_CAPABILITY]
                    shown.extend(kept)
                    evidence += [f"{capability}={provider['server']} ({provider['basis']})" for provider in kept]
                    if len(providers[capability]) > _MAX_PROVIDERS_PER_CAPABILITY:
                        evidence.append(f"{capability}_omitted={len(providers[capability]) - len(kept)}")
                servers_named = sorted({provider["server"] for provider in shown})
                location = asset["first_location"][asset_rule]
                where = (f" In the project '{situation.project}', " if situation.project is not None else " ")
                yield Finding(
                    finding_id=make_finding_id("cross_asset", rule_id, f"{placement['id']}:{situation.key}"),
                    rule_id=rule_id, source="cross_asset", evidence_level="clue", severity=severity, title=title,
                    summary=f"{asset['kind']} '{asset['source']}' carries the clue '{asset_rule}';"
                            f"{where}{', '.join(servers_named)} "
                            f"{'provide' if len(servers_named) > 1 else 'provides'} {', '.join(needed)}.",
                    owasp_asi=["ASI04"], channel="static",
                    location=FindingLocation(kind="file", path=location["path"], start_line=location["start_line"],
                                             end_line=location["end_line"]),
                    evidence=evidence,
                    metadata={"asset": asset["id"], "asset_kind": asset["kind"], "client": placement["client"],
                              "asset_rule": asset_rule, "capabilities": list(needed),
                              "context": {"kind": situation.kind, "project": situation.project},
                              "servers": servers_named,
                              "basis": {provider["server"]: provider["basis"] for provider in shown}},
                )


def _roles(server: dict[str, Any]) -> set[str]:
    """The parts of a toxic flow one server's tools are known to provide.

    ``untrusted`` is content from outside the agent: what a server with a network tool brings back,
    or what a server the client connects out to returns, since that comes from another machine.
    ``private`` is reading files, ``egress`` a network tool, ``destructive`` a tool that writes
    files or runs commands.
    """
    capabilities = set(server.get("capabilities") or ())
    roles: set[str] = set()
    if "file_read" in capabilities:
        roles.add("private")
    if capabilities & {"file_write", "command"}:
        roles.add("destructive")
    if "network" in capabilities or (server.get("client_side") or {}).get("connects_out"):
        roles.add("untrusted")
    if "network" in capabilities:
        roles.add("egress")
    return roles


def _flow(servers: tuple[dict[str, Any], ...]) -> dict[str, list[str]] | None:
    """The parts of the toxic flow the servers of one situation form, each with the servers that
    provide it; None unless all three are provided by at least two servers together."""
    parts: dict[str, list[str]] = {"untrusted": [], "private": [], "sink": []}
    for server in servers:
        roles = _roles(server)
        for part in parts:
            if (part == "sink" and roles & {"egress", "destructive"}) or (part != "sink" and part in roles):
                parts[part].append(server["id"])
    if all(parts.values()) and len({ident for holders in parts.values() for ident in holders}) >= 2:
        return parts
    return None


def _specific(name: str) -> bool:
    """A tool name that says something: long enough, and more than one word in it."""
    return len(name) >= 4 and bool(re.search(r"[_\-.]|[a-z][A-Z]", name))


def _references(texts: Iterable[str], names: Iterable[str]) -> set[str]:
    """The tool names these descriptions name as something to call: one that says something wherever
    it is written, and a plain word only right after words that tell the agent to call it. A
    description that merely contains a plain word that is also a tool's name is not a reference."""
    names, found = sorted(set(names)), set()
    for text in texts:
        found.update(_mentions([name for name in names if _specific(name)], text))
        found.update(name for match in _NAMED_CALL.finditer(text)
                     if (name := match["tool"].lower().rstrip(".,;:!?")) in names)
    return found


def referenced_tools(texts: Iterable[str], names: Iterable[str]) -> set[str]:
    """The tool names these descriptions name as something to call, by the shadowing reading above.

    `names` are the catalog's own tool names, lowercased; the result holds those the texts name. It
    is the same comparison the server findings make, for a caller that scans one catalog at a time.
    """
    return _references(texts, names)


def directive_language(text: str) -> bool:
    """Whether this text tells an agent which tool to call, which is what tool shadowing reads like."""
    return bool(_DIRECTIVE.search(text))


def _mentions(names: Iterable[str], text: str) -> list[str]:
    """The tool names a description names as whole words."""
    if not (names := sorted(set(names))) or not text:
        return []
    words = "|".join(re.escape(name) for name in names)
    return sorted({match.group(0).lower() for match in re.finditer(
        rf"(?<![A-Za-z0-9_-])(?:{words})(?![A-Za-z0-9_-])", text, re.I)})


def _finding(rule: str, client: str, situation: Context, discriminator: str, severity: str, summary: str,
             path: str, evidence: list[str], **metadata: Any) -> Finding:
    return Finding(
        finding_id=make_finding_id("cross_asset", rule, f"{client}:{situation.key}:{discriminator}"),
        rule_id=rule, source="cross_asset", evidence_level="clue", severity=severity, title=RULES[rule][0],
        summary=summary, owasp_asi=_SERVER_ASI[rule], channel="static",
        location=FindingLocation(kind="config", path=path), evidence=evidence,
        metadata={"client": client, "context": {"kind": situation.kind, "project": situation.project},
                  **metadata},
    )


def _toxic(client: str, situation: Context, base: Context | None) -> Iterator[Finding]:
    """The toxic flow of one situation. A project's situation repeats what holds wherever the client
    runs only when the project changes it: it completes a flow the other servers leave open, or
    adds the way out that was missing."""
    parts = _flow(situation.servers)
    if parts is None:
        return
    source = {server["id"]: server["source"] for server in situation.servers}
    egress = {server["id"] for server in situation.servers if "egress" in _roles(server)}
    base_ids = {server["id"] for server in base.servers} if base else set()
    if (base is not None and situation is not base and _flow(base.servers) is not None
            and (not egress or egress <= base_ids)):
        return  # The flow the base already has, with the same way out or without one.
    involved = {ident for holders in parts.values() for ident in holders}
    yield _finding(
        "toxic-flow-server-combination", client, situation, "flow", "high" if egress else "medium",
        f"Servers presented together for '{client}' bring in content from outside, read files, and "
        f"{'send data out or ' if egress else ''}change things.", source[parts["untrusted"][0]],
        [f"context={situation.kind}", *(f"{part}={','.join(sorted(holders)[:_MAX])}" for part, holders in parts.items())],
        servers=sorted(involved), **parts)


def _shadowing(client: str, situation: Context, descriptions: Mapping[str, Mapping[str, str]],
               added: set[str] | None) -> Iterator[Finding]:
    """Tool Shadowing among the servers of one situation whose tools were listed: a tool name two
    of them offer, or a description that names a tool of another. The descriptions are untrusted
    text that is compared here, in memory, and nothing of them is reported."""
    probed = [server for server in situation.servers if server.get("tools")]
    if len(probed) < 2:
        return
    source = {server["id"]: server["source"] for server in probed}
    own: dict[str, set[str]] = {}
    owners: dict[str, set[str]] = {}
    for server in probed:
        own[server["id"]] = {str(tool.get("name") or "").lower() for tool in server["tools"]}
        for name in own[server["id"]]:
            if name and name != sanitize.REDACTED:
                owners.setdefault(name, set()).add(server["id"])
    for name, holders in sorted(owners.items()):
        if len(holders) < 2 or (added is not None and not holders & added):
            continue
        listed = sorted(holders)
        # One of the same-named tools says it changes things and another says it does not.
        stated = {(tool.get("annotations") or {}).get("destructive_hint") for server in probed if server["id"] in holders
                  for tool in server["tools"] if str(tool.get("name") or "").lower() == name}
        yield _finding(
            "cross-server-tool-name-collision", client, situation, name, "high" if {True, False} <= stated else "medium",
            f"Tool '{name}' is offered by {len(listed)} servers presented together to '{client}'.",
            source[listed[0]], [f"tool={name}", *(f"server={ident}" for ident in listed[:_MAX])],
            tool=name, servers=listed)
    for server in probed:
        foreign = [name for name, holders in owners.items() if server["id"] not in holders]
        for tool, description in sorted(descriptions.get(server["id"], {}).items()):
            for name in sorted(_references([description], foreign)):
                holders = sorted(owners[name])
                if added is not None and not {server["id"], *holders} & added:
                    continue
                mutual = bool(_references(
                    [text for ident in holders for text in descriptions.get(ident, {}).values()], own[server["id"]]))
                yield _finding(
                    "cross-server-tool-description-reference", client, situation, f"{tool}->{name}",
                    "high" if _DIRECTIVE.search(description) or mutual else "medium",
                    f"The description of tool '{tool}' on '{server['id']}' names tool '{name}' of another server "
                    "presented with it.", source[server["id"]],
                    [f"tool={tool}", f"server={server['id']}", f"names_tool={name}",
                     f"of_server={','.join(holders[:_MAX])}", f"mutual={mutual}",
                     "description=<compared in memory, not recorded>"],
                    tool=tool, referenced_tool=name, servers=sorted({server["id"], *holders}), mutual=mutual)


def iter_server_findings(servers: list[dict[str, Any]], local_projects: dict[str, str],
                         authorized_projects: Mapping[str, str] | None = None, *,
                         tool_descriptions: Mapping[str, Mapping[str, str]] | None = None,
                         exclusive: Mapping[str, str] | None = None) -> Iterator[Finding]:
    """What the servers of one client make possible together, in every situation they are presented
    in. A project's situation reports only what its own servers take part in: what every project
    already has is reported once, for the situation that holds wherever the client runs."""
    for client in sorted({client for server in servers for client in clients_of(server)}):
        situations = contexts({"client": client, "scope": "user"}, servers, local_projects, authorized_projects,
                              exclusive=exclusive)
        base = next((situation for situation in situations if situation.kind == "user"), None)
        for situation in situations:
            yield from _toxic(client, situation, base)
            everywhere = {server["id"] for server in base.servers} if base else set()
            yield from _shadowing(client, situation, tool_descriptions or {},
                                  None if situation is base else {s["id"] for s in situation.servers} - everywhere)


def compose(assets: list[dict[str, Any]], servers: list[dict[str, Any]],
            local_projects: dict[str, str],
            authorized_projects: Mapping[str, str] | None = None) -> list[Finding]:
    """One finding per instruction asset, composition and context that the configuration makes
    possible."""
    return list(iter_compose(assets, servers, local_projects, authorized_projects))
