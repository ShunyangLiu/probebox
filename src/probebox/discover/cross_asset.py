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

from collections.abc import Iterator, Mapping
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


_MAX_PROVIDERS_PER_CAPABILITY = 16


def placements(asset: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Each client and scope in which this physical asset is loaded."""
    yield {key: asset[key] for key in ("client", "scope", "root", "_root") if key in asset}
    yield from asset.get("_placements", ())


def _same_client(asset: dict[str, Any], servers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """All servers configured for the same client (including disabled overrides before merging)."""
    return [server for server in servers
            if server["client"] == asset["client"]
            and server.get("scope") in ("user", "project", "local")]


def _merge_servers(everywhere: tuple[dict[str, Any], ...],
                   project_servers: list[dict[str, Any]],
                   local_servers: list[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    """Merge user, project, and project-local servers in precedence order (local > project > user)
    using each server's stable internal identity key (never its redacted display name), then drop
    entries whose effective merged state is ``enabled: false``."""
    by_key: dict[str, dict[str, Any]] = {}
    for layer in (everywhere, project_servers, local_servers):
        for server in layer:
            key = str(server.get("_identity_key") or server.get("name") or server["id"])
            by_key[key] = server
    return tuple(server for server in by_key.values() if server.get("enabled") is not False)


def contexts(asset: dict[str, Any], servers: list[dict[str, Any]], local_projects: dict[str, str],
             authorized_projects: Mapping[str, str] | None = None) -> list[Context]:
    """Every situation in which the asset is loaded, each with the effective servers it is loaded with.

    A server configured for the user applies everywhere (unless overridden by name in a project).
    Each authorized project root forms one project context combining user servers, that project's
    own ``project`` servers, and ``local`` servers targeting that exact project path. Unauthorized
    ``local`` projects outside the audited roots are never combined with user assets.
    """
    visible = _same_client(asset, servers)
    everywhere = tuple(server for server in visible if server["scope"] == "user")
    effective_user = _merge_servers(everywhere, [], [])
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
            merged = _merge_servers(everywhere, proj_own, proj_local)
            found.append(Context(f"project:{proj_label}", "project", proj_label, merged))
        return found
    proj_own = [server for server in visible if server["scope"] == "project" and server.get("root") == asset["root"]]
    proj_local = [server for server in visible if (
        server["scope"] == "local" and asset.get("_root") is not None
        and local_projects.get(server["id"]) == asset["_root"])]
    merged = _merge_servers(everywhere, proj_own, proj_local)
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


def _satisfied(asset_rule: str, needed: tuple[str, ...], providers: dict[str, list[dict[str, str]]]) -> bool:
    return all(capability in providers for capability in needed)


def iter_compose(assets: list[dict[str, Any]], servers: list[dict[str, Any]],
                 local_projects: dict[str, str],
                 authorized_projects: Mapping[str, str] | None = None) -> Iterator[Finding]:
    """Yield one finding per instruction asset, composition and context that the configuration makes
    possible, without materializing an unbounded intermediate list."""
    bindings = (
        (asset, placement, index)
        for asset in assets if asset.get("status") == "scanned" and asset.get("rules")
        for index, placement in enumerate(placements(asset))
    )
    for asset, placement, index in bindings:
        situations = contexts(placement, servers, local_projects, authorized_projects)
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
                bounded_evidence = [f"asset_rule={asset_rule}", f"asset={asset['kind']}", f"context={situation.kind}"]
                shown_providers: list[dict[str, str]] = []
                for capability in needed:
                    cap_list = providers[capability]
                    kept = cap_list[:_MAX_PROVIDERS_PER_CAPABILITY]
                    shown_providers.extend(kept)
                    for provider in kept:
                        bounded_evidence.append(f"{capability}={provider['server']} ({provider['basis']})")
                    if len(cap_list) > _MAX_PROVIDERS_PER_CAPABILITY:
                        bounded_evidence.append(
                            f"{capability}_omitted={len(cap_list) - _MAX_PROVIDERS_PER_CAPABILITY}"
                        )
                unique_servers = sorted({item["server"] for item in shown_providers})
                basis_map = {item["server"]: item["basis"] for item in shown_providers}
                location = asset["first_location"][asset_rule]
                where = (f" In the project '{situation.project}', " if situation.project is not None else " ")
                identity = f"{asset['id']}:{situation.key}"
                if index:
                    identity = f"{identity}:{placement['client']}:{placement['scope']}:{placement['root']}"
                yield Finding(
                    finding_id=make_finding_id("cross_asset", rule_id, identity),
                    rule_id=rule_id, source="cross_asset", evidence_level="clue", severity=severity, title=title,
                    summary=f"{asset['kind']} '{asset['source']}' carries the clue '{asset_rule}';"
                            f"{where}{', '.join(unique_servers)} "
                            f"{'provide' if len(unique_servers) > 1 else 'provides'} {', '.join(needed)}.",
                    owasp_asi=["ASI04"], channel="static",
                    location=FindingLocation(kind="file", path=location["path"], start_line=location["start_line"],
                                             end_line=location["end_line"]),
                    evidence=bounded_evidence,
                    metadata={"asset": asset["id"], "asset_kind": asset["kind"], "client": placement["client"],
                              "asset_rule": asset_rule, "capabilities": list(needed),
                              "context": {"kind": situation.kind, "project": situation.project},
                              "servers": unique_servers,
                              "basis": basis_map},
                )


def compose(assets: list[dict[str, Any]], servers: list[dict[str, Any]],
            local_projects: dict[str, str],
            authorized_projects: Mapping[str, str] | None = None) -> list[Finding]:
    """One finding per instruction asset, composition and context that the configuration makes
    possible."""
    return list(iter_compose(assets, servers, local_projects, authorized_projects))
