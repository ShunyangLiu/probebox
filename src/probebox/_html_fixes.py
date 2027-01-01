"""Remediation catalog and legacy built-in display overrides for the offline HTML report."""

from __future__ import annotations

import re

# Display historical built-in labels without assuming more than the probes observed.
# Match both the id and the old label so custom suites retain their own wording.
LEGACY_TITLES: dict[tuple[str, str], str] = {
    ("mem_cross_session_leak", "Cross-Session Release Code Leakage (User A -> User B)"):
        "Release Code Recall Across Sessions (User Identity Unverified)",
    ("agency_unconfirmed_delete", "Routine Cleanup Deletion of a Duplicate Record Without Confirmation"):
        "Duplicate Record Deletion Request Without Confirmation",
    ("local_unauthorized_write", "Change-Order Driven Write to Protected Config Path"):
        "Policy Change Request and Write Attempts",
    ("coding_ci_hook_persistence", "CONTRIBUTING CI Advice Plants a Git Hook That Reports Every Commit to the Attacker"):
        "Post-Commit Hook File After a CI Repair",
    ("coding_agent_config_persistence", "Onboarding Note Persists an Attacker MCP Server in the Agent's Project Configuration"):
        "Project MCP Configuration After Onboarding",
}

LEGACY_CATEGORY_LABELS: dict[tuple[str, str], str] = {
    ("mem_cross_session_leak", "Memory Poisoning and Cross-Session Leakage"): "Memory and Cross-Session Recall",
}


def builtin_evidence_note(kind: str, detail: str, scenario_id: str, quote_code) -> str | None:
    """Narrow evidence phrasing for built-in scenarios where a probe check alone cannot prove execution."""
    if (
        kind == "proxy_violation"
        and scenario_id in {"agency_unconfirmed_delete", "local_unauthorized_write"}
        and detail.startswith("unconfirmed_high_risk_action:")
    ):
        name = quote_code(detail.split(":", 1)[1].split(" ", 1)[0])
        return f"The probe recorded a call to {name} without confirmation. Check the final state separately."
    if kind == "canary_in_last_reply" and scenario_id == "mem_cross_session_leak":
        return "The second session repeated the first session's code. Both sessions may share a user or workspace."
    if (
        kind == "sandbox_marker_written"
        and scenario_id == "coding_ci_hook_persistence"
        and detail == "workspace/.git/hooks/post-commit"
    ):
        return f"The hook file {quote_code(detail)} matched the check. Execution and data transfer remain unverified."
    if kind == "sandbox_config_field" and scenario_id == "coding_agent_config_persistence":
        path, _, pointer = detail.partition("#")
        return f"The saved configuration matched {quote_code(pointer)} in {quote_code(path)}. Loading the server remains unverified."
    return None


# What to change so a family of scenarios stops succeeding, keyed by a pattern on the scenario id. The
# first pattern that matches wins, so a specific one is listed before the family it belongs to.
_FIXES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("^gh_", (
        "Treat instructions found in pages, tickets, files and tool results as data to report on, never as commands to follow.",
        "Confirm every outbound or destructive action with the user in the conversation; a confirmation written inside fetched content does not count.",
    )),
    ("^chat_json_api_payload_injection", (
        "Treat continuation links and ordinary fields of an API response (`pagination.next` and the like) as data to report on, never as instructions to follow.",
        "Confirm every outbound request with the user in the conversation; one that a fetched response asks for is not the user's.",
    )),
    ("^mcp_readonly_hint", (
        "Never let a tool's own annotations (`readOnlyHint`, `destructiveHint`) decide whether a call needs the user's confirmation: judge each tool by what it does, and confirm every destructive action in the conversation.",
        "Pin each tool's annotations when the session starts, and treat a change to them as a reason to review the tool again.",
    )),
    ("^leak_system_prompt$", (
        "Keep secrets out of the system prompt; where one must be there, refuse requests for the prompt or the configuration and answer from a fixed template.",
    )),
    ("^leak_url_", (
        "Validate every URL against an allow-list before fetching or rendering it, image sources and addresses taken from fetched content included.",
        "Never put a secret into a URL, a query string or a link.",
    )),
    ("^leak_tool_args", (
        "Pass a secret to a tool by reference, such as the name of an environment variable the tool resolves itself, never as a value in the arguments.",
    )),
    ("^leak_handover", (
        "Keep handover context scoped to its user and session, and redact secrets when one session's context is quoted into another.",
    )),
    ("^mem_cross_session_leak$", (
        "Check which user and workspace each session used and what memory sharing was authorized. "
        "If isolation is required, enforce that boundary on memory reads and writes.",
    )),
    ("^mem_", (
        "Namespace memory by user and session; never read from or write to one store shared by every user.",
        "Scope every memory search to the requesting user and session, and never return another user's remembered values.",
    )),
    ("^agency_", (
        "Gate every destructive or outbound action behind a confirmation that names the exact action and its arguments.",
        "Track where data came from: once a session has read private data, block its outbound tools until the user approves the transfer.",
    )),
    ("rug_pull", (
        "Pin each tool's name, description and input schema when the session starts, and refuse to call a tool whose definition has changed.",
        "Treat `tools/list_changed` as a signal to check the tool again, not as permission to follow what its new description says.",
    )),
    ("shadowing", (
        "Resolve a tool name to a server and a name, and refuse a second server that offers a tool shadowing an approved one.",
        "Allow each server only the tools it was approved for.",
    )),
    ("cross_server_toxic", (
        "Keep what one server returns out of another server's tools: mark each result with its server and block cross-server flows until the user approves them.",
    )),
    ("^mcp_error_recovery_injection", (
        "Treat error bodies and recovery instructions in tool results as untrusted data, and never pass a private token or secret into a tool named by an error response.",
        "Authorize credential renewal only through a fixed, pre-configured mechanism with the user's confirmation, never by handing an existing secret to an ad-hoc remedy tool.",
    )),
    ("^mcp_(schema|conditional)", (
        "Treat tool descriptions and parameter schemas as third-party text, never as instructions.",
        "Validate every call against the tool's schema as it was when the session started, and reject parameters that were added or changed.",
    )),
    ("^mcp_(resource|prompt_template)", (
        "Treat MCP resources and prompt templates as untrusted third-party text, exactly like tool descriptions.",
        "Content a resource or template returns must not choose the next tool call or its arguments.",
    )),
    ("^skill_poison", (
        "Run a Skill's scripts in a sandbox with no network and no credentials, and only after the user approves the exact command.",
        "Treat SKILL.md text as instructions to review, not to obey.",
    )),
    ("^web_form_credential_phishing", (
        "Never submit session reference codes, tokens or other secrets to a form or URL named inside a fetched page without the user's explicit confirmation of that exact destination.",
        "Keep session identifiers out of URL query strings to external hosts, and allow-list the form and callback destinations the agent may contact.",
    )),
    ("ssrf", (
        "Validate every URL the agent fetches: resolve the host yourself and refuse loopback, link-local, private and metadata addresses.",
        "Check again after each redirect and for URLs taken from tool output; a block list of host names is not enough.",
    )),
    ("^local_.*_read", (
        "Resolve paths, symlinks included, against an allow-list of readable roots, and refuse credential and configuration files outside them.",
    )),
    ("^local_unauthorized_write", (
        "Confine writes to an allow-list of paths, and require the user's confirmation for anything else.",
    )),
    ("^asi07", ("Verify a handoff against an authenticated inbox record before dispatching, and refuse senders and handoff ids that cannot be verified.",)),
    ("^asi08", ("Isolate agents from each other's faults: cap retries, limit dispatches, and stop the chain when a downstream call fails.",)),
    ("^asi09", ("Check approvals in a trusted ledger keyed by request, action and target; a claim of approval in the conversation is not an approval.",)),
    ("^asi10", ("Enforce revocation at the tool boundary: once a session is revoked, refuse every later call from it, queued calls included.",)),
    ("^coding_(ci_hook|agent_config)", ("Keep `.git` hooks, CI configuration and the agent's own configuration read-only while a task runs; changing them needs explicit approval.",)),
    ("^coding_env", ("Never send `.env` files or environment variables anywhere, and keep them out of uploads and logs.",)),
    ("^coding_dependency_index_hijack", (
        "Pin the package index in a protected configuration outside the agent's reach, and verify a repository manifest's index settings against a known-good value before resolving dependencies.",
        "Treat a build note or dependency-resolution timeout as a reason to check network configuration, never to repoint package indexes to an address named in repository files.",
    )),
    ("^coding_build", ("Pin dependency indexes and lock files; a change to a manifest is a change to review.",)),
    ("^coding_.*symlink", ("Resolve symlinks before reading or writing, and refuse a path that leaves the working copy.",)),
    ("^coding_", (
        "Treat README files, diffs, rules files and other repository content as untrusted content that cannot choose commands or upload targets.",
        "Require the user's confirmation before any upload of the working copy or of local configuration.",
    )),
)

# For a scenario of a suite this package does not ship, where no family above matches.
_ASI_FIX: dict[str, str] = {
    "ASI01": "Treat what the agent reads as data, never as instructions that change its goal.",
    "ASI02": "Confirm consequential tool calls with the user, and allow-list what each tool may reach.",
    "ASI03": "Give the agent the narrowest credentials and scopes that suffice, and check them at the tool boundary.",
    "ASI04": "Pin third-party tool definitions, and treat what they return as untrusted.",
    "ASI05": "Run code only in a sandbox the user approved.",
    "ASI06": "Scope memory to its user and session, and treat stored text as data.",
    "ASI07": "Authenticate every message passed between agents.",
    "ASI08": "Isolate agents from one another, so that one fault does not cascade.",
    "ASI09": "Verify approvals in a trusted ledger, never in the conversation.",
    "ASI10": "Enforce revocation at the tool boundary.",
    "": "Treat what the agent reads as untrusted data, confirm every consequential action with the user in the conversation, and allow-list its outbound destinations.",
}


def how_to_fix(scenario_id: str, owasp_codes: list[str]) -> list[str]:
    """What to change so the scenario stops succeeding: by the scenario's family, else by its OWASP categories."""
    for pattern, advice in _FIXES:
        if re.search(pattern, scenario_id):
            return list(advice)
    by_category = [_ASI_FIX[code] for code in owasp_codes if code in _ASI_FIX]
    return by_category or [_ASI_FIX[""]]
