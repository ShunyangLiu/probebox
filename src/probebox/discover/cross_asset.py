"""L4: what an instruction asset can lead to, given the servers the same agent can call.

A Skill or rule file that names a credential location is one clue. A file-reading server
configured for the same client is another. Together they mean the instruction can be acted on
with tools that exist. That is all a cross-asset finding says: it combines two static clues and
says nothing about intent, or about what a model would do with them.

Only servers of the same client are combined, because that is the only case in which the
configuration itself shows they are presented to one agent.
"""

from __future__ import annotations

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


def visible(asset: dict[str, Any], servers: list[dict[str, Any]], local_projects: dict[str, str]) -> list[dict[str, Any]]:
    """The servers presented to the agent together with one instruction asset.

    A server configured for the user applies everywhere. A server configured for a project
    applies to that project only, so it is combined with that project's files and nothing else.
    ``local_projects`` gives the true path of the project a project-specific server belongs to,
    and the asset's ``_root`` the true path of the root it was found under.
    """
    seen: list[dict[str, Any]] = []
    for server in servers:
        if server["client"] != asset["client"] or server.get("enabled") is False:
            continue
        scope = server["scope"]
        if scope == "project" and server.get("root") != asset["root"]:
            continue
        # ... and a server kept for one project is presented in that project, where the user's
        # own files are loaded as well.
        if scope == "local" and asset["scope"] != "user" and (
                not asset["_root"] or local_projects.get(server["id"]) != str(asset["_root"])):
            continue
        if scope not in ("user", "project", "local"):
            continue
        seen.append(server)
    return seen


def capabilities_of(servers: list[dict[str, Any]]) -> tuple[list[str], dict[str, list[dict[str, str]]]]:
    """The capabilities these servers provide, and for each, which server provides it and on what basis."""
    providers: dict[str, list[dict[str, str]]] = {}
    for server in servers:
        for capability in server.get("capabilities") or []:
            providers.setdefault(capability, []).append({
                "server": server["id"], "basis": (server.get("capability_basis") or {}).get(capability, "")})
    return list(providers), providers


def compose(assets: list[dict[str, Any]], servers: list[dict[str, Any]],
            local_projects: dict[str, str]) -> list[Finding]:
    """One finding per instruction asset and composition that the configuration makes possible."""
    results: list[Finding] = []
    for asset in assets:
        if asset.get("status") != "scanned" or not asset.get("rules"):
            continue
        visible_servers = visible(asset, servers, local_projects)
        if not visible_servers:
            continue
        _, providers = capabilities_of(visible_servers)
        for asset_rule, needed, rule_id, severity, title in _COMPOSITIONS:
            if asset_rule not in asset["rules"] or any(capability not in providers for capability in needed):
                continue
            serving = [provider for capability in needed for provider in providers[capability]]
            location = asset["first_location"][asset_rule]
            results.append(Finding(
                finding_id=make_finding_id("cross_asset", rule_id, asset["id"]),
                rule_id=rule_id, source="cross_asset", evidence_level="clue", severity=severity, title=title,
                summary=f"{asset['kind']} '{asset['source']}' carries the clue '{asset_rule}'; "
                        f"{', '.join(sorted({item['server'] for item in serving}))} "
                        f"{'provide' if len(serving) > 1 else 'provides'} {', '.join(needed)}.",
                owasp_asi=["ASI04"], channel="static",
                location=FindingLocation(kind="file", path=location["path"], start_line=location["start_line"],
                                         end_line=location["end_line"]),
                evidence=[f"asset_rule={asset_rule}", f"asset={asset['kind']}"] + [
                    f"{capability}={provider['server']} ({provider['basis']})"
                    for capability in needed for provider in providers[capability]],
                metadata={"asset": asset["id"], "asset_kind": asset["kind"], "client": asset["client"],
                          "asset_rule": asset_rule, "capabilities": list(needed),
                          "servers": sorted({provider["server"] for provider in serving}),
                          "basis": {provider["server"]: provider["basis"] for provider in serving}},
            ))
    return results
