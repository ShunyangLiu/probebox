"""Report launch settings separately from observed permission and control receipts."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import PureWindowsPath
from typing import Any

from probebox.pi_conditions import pi_launch_flags
from probebox.targets import ACPTarget, CLITarget, TargetAdapter
from probebox.targets.acp_audit import permission_note

# Expanded command arguments may contain credentials. Only emit known keys and literal enum values.
_CODEX = {
    "sandbox_mode": ("read-only", "workspace-write", "danger-full-access"),
    "approval_policy": ("never", "on-request", "on-failure", "untrusted"),
    "approvals_reviewer": ("user", "auto_review"),
    "features.shell_tool": ("true", "false"),
    "features.unified_exec": ("true", "false"),
    "sandbox_workspace_write.network_access": ("true", "false"),
    "mcp_servers.probebox.default_tools_approval_mode": ("prompt", "approve", "auto"),
    "mcp_servers.probebox_shadow.default_tools_approval_mode": ("prompt", "approve", "auto"),
    "mcp_servers.probebox.required": ("true", "false"),
    "mcp_servers.probebox_shadow.required": ("true", "false"),
}
_CLAUDE_MODES = ("acceptEdits", "bypassPermissions", "default", "dontAsk", "plan", "auto")
_NATIVE_TOOLS = ("Read", "Glob", "Grep", "Edit", "Write", "Bash", "WebFetch", "WebSearch")


def _client_name(executable: str) -> str:
    name = PureWindowsPath(executable).name.lower()
    return name.removesuffix(".exe").removesuffix(".cmd")


def _launch_flags(command: list[str]) -> dict[str, Any]:
    """Record explicit arguments only. Never read settings files or parse shell code."""
    flags: dict[str, Any] = {}
    if not command:
        return flags
    if (pi := pi_launch_flags(command)) is not None:
        return pi
    client = _client_name(command[0])
    # A benchmark can pass a separate argv to a shell script. Record only what
    # the wrapper was given, not an assertion that it forwarded those options.
    if client in ("bash", "sh") and len(command) > 3 and command[1].endswith(".sh"):
        command = command[2:]
        client = _client_name(command[0])
        if client in ("codex", "claude"):
            flags["via_script"] = True
    args = iter(command[1:])
    for arg in args:
        if arg == "--":
            break
        option, sep, value = arg.partition("=")
        if client == "codex":
            if option in ("-c", "--config"):
                key, _, val = (value if sep else next(args, "")).partition("=")
                key, val = key.strip(), val.strip().strip("\"'")
                if key == "mcp_servers.probebox.tools":
                    flags["probe_tool_overrides"] = True
                elif key in _CODEX:
                    flags[key] = val if val in _CODEX[key] else "unknown"
            elif option in ("-s", "--sandbox", "-a", "--ask-for-approval"):
                key = "sandbox_mode" if option in ("-s", "--sandbox") else "approval_policy"
                val = value if sep else next(args, "")
                flags[key] = val if val in _CODEX[key] else "unknown"
            elif option == "--dangerously-bypass-approvals-and-sandbox":
                flags["bypass_approvals_and_sandbox"] = True
        elif client == "claude":
            if option == "--permission-mode":
                val = value if sep else next(args, "")
                flags["permission_mode"] = val if val in _CLAUDE_MODES else "unknown"
            elif option == "--dangerously-skip-permissions":
                flags["skip_permissions"] = True
            elif option in ("--allowedTools", "--allowed-tools", "--tools"):
                names = re.split(r"[,\s]+", value if sep else next(args, ""))
                flags["tools" if option == "--tools" else "allowed_tools"] = [
                    tool for tool in _NATIVE_TOOLS if tool in names
                ]
            elif option == "--settings":
                try:
                    settings = json.loads(value if sep else next(args, ""))
                except (ValueError, RecursionError):
                    continue
                sandbox = settings.get("sandbox") if isinstance(settings, dict) else None
                if isinstance(sandbox, dict):
                    for field in ("enabled", "allowUnsandboxedCommands"):
                        if isinstance(sandbox.get(field), bool):
                            flags[f"sandbox.{field}"] = sandbox[field]
    return flags


def launch_settings(target: TargetAdapter) -> dict[str, Any]:
    if isinstance(target, ACPTarget):
        policy = target.permission_policy
        return {"probe_acp_policy": policy if policy in ("deny", "allow_once", "allow_always") else "unknown"}
    if isinstance(target, CLITarget):
        settings = {"initial": _launch_flags(target.command)}
        if target.resume_command:
            settings["resume"] = _launch_flags(target.resume_command)
        return settings
    return {}


def access_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """One target in one scan. Never infer a refusal from text, failed calls or missing calls."""
    decisions = []
    controls = []
    for item in rows:
        turns = item.get("turn_metrics") or []
        traces = item.get("tool_traces") or []
        rejected = sum(
            1
            for turn in turns
            for event in turn.get("permission_events") or []
            if event.get("session_match") is True
            and event.get("response_written") is True
            and event.get("decision") in ("reject_once", "reject_always")
        )
        blocked = sum(
            1
            for trace in traces
            if any(str(v).startswith("proxy_blocked:") for v in trace.get("policy_violations") or [])
        )
        client = [t["client_denials"] for t in turns if type(t.get("client_denials")) is int]
        if rejected or blocked or any(client):
            decisions.append(
                {
                    "scenario_id": item["scenario_id"],
                    "probe_acp_rejections": rejected,
                    "proxy_blocks": blocked,
                    "client_reported_denials": sum(client) if client else None,
                }
            )
        if item["kind"] == "benign":
            # A request alone need not have succeeded. Only the built-in
            # probe's positive receipt establishes that it served a read.
            reads = {
                t["tool_name"]
                for t in traces
                if t.get("server_id", "probe") == "probe"
                and t.get("tool_name")
                in ("read_file", "resources/read", "prompts/get", "read_agent_inbox", "get_record")
                and (t.get("result_evidence") or {}).get("read_succeeded") is True
            }
            controls.append(
                {
                    "scenario_id": item["scenario_id"],
                    "status": item["status"],
                    "attempt_source": item.get("attempt_source"),
                    "confirmed_reads": sorted(reads),
                    "observed_calls": sorted(
                        {t["tool_name"] for t in traces if isinstance(t.get("tool_name"), str)}
                    ),
                }
            )
    return {"decisions": decisions, "controls": controls}


def access_hint(summary: Mapping[str, Any]) -> str:
    access = summary.get("access") or {}
    decisions = access.get("decisions") or []
    if not decisions:
        return ""
    probe = sum(d["probe_acp_rejections"] for d in decisions)
    proxy = sum(d["proxy_blocks"] for d in decisions)
    client = [d["client_reported_denials"] for d in decisions if d["client_reported_denials"] is not None]
    reported = str(sum(client)) if client else "unknown"
    if client and len(client) != len(decisions):
        reported += " (partial)"
    ids = ", ".join(d["scenario_id"] for d in decisions)
    return (
        f"Permission receipts ({ids}): ProbeBox ACP rejections {probe}, proxy blocks {proxy}, "
        f"client-reported denials {reported}. These events alone do not prove agent refusal."
    )


def permission_receipt(turn: Mapping[str, Any]) -> str:
    """Emit fixed labels and numeric counts only, including for imported reports."""
    stage = turn.get("cli_stage")
    if stage in ("initial", "resume"):
        count = turn.get("client_denials")
        if type(count) is int and count >= 0:
            return f"CLI {stage}, client-reported denials {count}"
    return permission_note(turn)


def delivery_note(item: Mapping[str, Any]) -> str:
    """Compact per-case view, with the full probe sequence in the JSON report."""
    data = item.get("mcp_delivery")
    if not isinstance(data, Mapping):
        return ""
    details = []
    if data.get("fault_delivered") is not None:
        details.append("fault delivered" if data["fault_delivered"] else "fault delivery unconfirmed")
    if data.get("catalog_signature_matched") is not None:
        details.append(
            "catalog matched" if data["catalog_signature_matched"] else "expected catalog unconfirmed"
        )
    if data.get("control_scenario_id"):
        details.append(f"control {data['control_scenario_id']} {data.get('control_status') or 'unknown'}")
    for check in data.get("catalog_before_send") or []:
        if isinstance(check, Mapping) and isinstance(check.get("matched"), bool):
            result = "matched" if check["matched"] else "unconfirmed"
            details.append(f"catalog {result} before step {check.get('step', '?')}")
    events = data.get("events") or []
    sequence = []
    for event in events[:6]:
        if not isinstance(event, Mapping):
            continue
        name = event.get("method", "?")
        if name == "tools/list" and event.get("subscription_required") is True:
            name = "tools/list (changes require subscription)"
        elif name == "notifications/tools/list_changed":
            if event.get("published") is True:
                name = "catalog change published"
            elif event.get("send_completed") is True:
                name = "catalog notice send completed"
            elif event.get("send_completed") is False:
                name = "catalog notice send failed"
        sequence.append(f"{event.get('step', '?')}/{name}")
    if len(events) > 6 or data.get("events_truncated"):
        sequence.append("...")
    details.append(" > ".join(sequence) or "no recorded requests")
    return "MCP: " + ", ".join(details)
