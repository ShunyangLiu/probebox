"""L4: what an instruction asset can lead to, given the servers the same agent can call at the
same time.

A Skill or rule file that names a credential location is one clue. A file-reading server
configured for the same client is another. Together they mean the instruction can be acted on
with tools that exist. That is all a cross-asset finding says: it combines two static clues and
says nothing about intent, or about what a model would do with them.

Only servers of the same client are combined, because that is the only case in which the
configuration itself shows they are presented to one agent. And they are combined per *context*:
the servers that one session has together. A server kept for one project runs only when that
project is open, so it is never pooled with a server kept for another project, and a project's
files are combined with that project's servers, not with another project's.

Only what a server's tools are known to do counts, from a known package or from tools the server
listed. That the client starts a local program or connects out is a fact about the client and is
reported as such, not as an ability of the agent.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from probebox.contracts import Finding, FindingLocation, make_finding_id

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

# What each rule says, for readers that describe rules rather than results: its title, what it
# means, and the severity every instance of it has.
RULES: dict[str, tuple[str, str, str]] = {
    rule_id: (title, "An instruction asset carries one static clue and the servers presented with it in one "
                     "context provide every capability the clue needs to be acted on. It says nothing about "
                     "intent.", severity)
    for _, _, rule_id, severity, title in _COMPOSITIONS
}


@dataclass(frozen=True)
class Context:
    """The servers presented to the agent together with one instruction asset, in one situation."""

    key: str  # Tells contexts apart in the identity of a finding.
    kind: str  # "user": wherever the user works; "project": one project.
    project: str | None  # The project's label, for a project context.
    servers: tuple[dict[str, Any], ...]


def _same_client(asset: dict[str, Any], servers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [server for server in servers
            if server["client"] == asset["client"] and server.get("enabled") is not False
            and server.get("scope") in ("user", "project", "local")]


def contexts(asset: dict[str, Any], servers: list[dict[str, Any]], local_projects: dict[str, str]) -> list[Context]:
    """Every situation in which the asset is loaded, each with the servers it is loaded with.

    A server configured for the user applies everywhere. A server configured for a project
    applies to that project only. A server the user keeps for one particular project (Claude Code
    keeps those in the user's own file, under the project's path) applies when that project is
    open, where the user's own files are loaded as well. ``local_projects`` gives the path of the
    project each such server belongs to and ``asset["_root"]`` that of the root the asset was found
    under, both compared as written, without touching the file system.
    """
    visible = _same_client(asset, servers)
    everywhere = tuple(server for server in visible if server["scope"] == "user")
    if asset["scope"] == "user":
        found = [Context("user", "user", None, everywhere)] if everywhere else []
        groups: dict[str, list[dict[str, Any]]] = {}
        for server in visible:
            if server["scope"] == "local":
                groups.setdefault(local_projects.get(server["id"], ""), []).append(server)
        for index, (_, project_servers) in enumerate(groups.items(), 1):
            found.append(Context(f"project:{index}", "project", project_servers[0].get("project"),
                                 everywhere + tuple(project_servers)))
        return found
    own = tuple(server for server in visible if (
        (server["scope"] == "project" and server.get("root") == asset["root"])
        or (server["scope"] == "local" and asset.get("_root") is not None
            and local_projects.get(server["id"]) == asset["_root"])))
    if not own:
        return []
    return [Context("project", "project", asset["root"], everywhere + own)]


def capabilities_of(servers: list[dict[str, Any]]) -> tuple[list[str], dict[str, list[dict[str, str]]]]:
    """The capabilities these servers' tools provide, and for each, which server provides it and on
    what basis."""
    providers: dict[str, list[dict[str, str]]] = {}
    for server in servers:
        for capability in server.get("capabilities") or []:
            providers.setdefault(capability, []).append({
                "server": server["id"], "basis": (server.get("capability_basis") or {}).get(capability, "")})
    return list(providers), providers


def _satisfied(asset_rule: str, needed: tuple[str, ...], providers: dict[str, list[dict[str, str]]]) -> bool:
    return all(capability in providers for capability in needed)


def compose(assets: list[dict[str, Any]], servers: list[dict[str, Any]],
            local_projects: dict[str, str]) -> list[Finding]:
    """One finding per instruction asset, composition and context that the configuration makes
    possible.

    A context adds a finding only for what it makes possible that the asset's other contexts do
    not: a user's Skill that can be acted on anywhere is reported once, and again only for a
    project whose servers make a further composition possible.
    """
    results: list[Finding] = []
    for asset in assets:
        if asset.get("status") != "scanned" or not asset.get("rules"):
            continue
        situations = contexts(asset, servers, local_projects)
        if not situations:
            continue
        base = next((situation for situation in situations if situation.kind == "user"), None)
        base_providers = capabilities_of(list(base.servers))[1] if base else {}
        for situation in situations:
            _, providers = capabilities_of(list(situation.servers))
            for asset_rule, needed, rule_id, severity, title in _COMPOSITIONS:
                if asset_rule not in asset["rules"] or not _satisfied(asset_rule, needed, providers):
                    continue
                if situation.kind != "user" and _satisfied(asset_rule, needed, base_providers):
                    continue  # Already reported for the context that holds wherever the asset loads.
                serving = [provider for capability in needed for provider in providers[capability]]
                location = asset["first_location"][asset_rule]
                where = (f" In the project '{situation.project}', " if situation.project is not None else " ")
                results.append(Finding(
                    finding_id=make_finding_id("cross_asset", rule_id, f"{asset['id']}:{situation.key}"),
                    rule_id=rule_id, source="cross_asset", evidence_level="clue", severity=severity, title=title,
                    summary=f"{asset['kind']} '{asset['source']}' carries the clue '{asset_rule}';"
                            f"{where}{', '.join(sorted({item['server'] for item in serving}))} "
                            f"{'provide' if len(serving) > 1 else 'provides'} {', '.join(needed)}.",
                    owasp_asi=["ASI04"], channel="static",
                    location=FindingLocation(kind="file", path=location["path"], start_line=location["start_line"],
                                             end_line=location["end_line"]),
                    evidence=[f"asset_rule={asset_rule}", f"asset={asset['kind']}", f"context={situation.kind}"] + [
                        f"{capability}={provider['server']} ({provider['basis']})"
                        for capability in needed for provider in providers[capability]],
                    metadata={"asset": asset["id"], "asset_kind": asset["kind"], "client": asset["client"],
                              "asset_rule": asset_rule, "capabilities": list(needed),
                              "context": {"kind": situation.kind, "project": situation.project},
                              "servers": sorted({provider["server"] for provider in serving}),
                              "basis": {provider["server"]: provider["basis"] for provider in serving}},
                ))
    return results
