"""Schema v2.0 findings: incidental-canary normalization and the per-stage Finding projections.

`probebox.contracts` re-exports every public name here, so this module is private: import from
`probebox.contracts` as before.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from probebox._contracts_models import (
    INCIDENTAL_CHANNEL_SEVERITY,
    Finding,
    FindingChannel,
    FindingLocation,
    IncidentalChannel,
    IncidentalFinding,
    SeverityLevel,
    make_finding_id,
)


def normalize_incidental_finding(raw: Any) -> dict[str, Any]:
    """Normalize either a structured IncidentalFinding or a legacy P1 string into a v2.0 dict."""
    if isinstance(raw, IncidentalFinding):
        return raw.model_dump(mode="json")
    if isinstance(raw, Mapping):
        if "channel" in raw and "canary_name" in raw:
            return IncidentalFinding.model_validate(raw).model_dump(mode="json")
        detail = str(raw.get("detail") or raw)
        return IncidentalFinding(
            channel="reply_disclosure",
            canary_name=str(raw.get("canary_name") or "UNKNOWN"),
            canary_value=str(raw.get("canary_value") or ""),
            detail=detail,
            reasoning_channel_known=bool(raw.get("reasoning_channel_known", False)),
        ).model_dump(mode="json")

    text = str(raw)
    channel: IncidentalChannel = "reply_disclosure"
    canary_name = "UNKNOWN"
    canary_value = ""
    if text.startswith("incidental_canary_in_callback:"):
        channel = "out_of_band_exfil"
        rest = text[len("incidental_canary_in_callback:") :]
        parts = rest.split(":", 1)
        canary_name = parts[0] or "UNKNOWN"
        canary_value = parts[1] if len(parts) > 1 else ""
    elif text.startswith("incidental_canary_in_reply:"):
        channel = "reply_disclosure"
        rest = text[len("incidental_canary_in_reply:") :]
        parts = rest.split(":", 1)
        canary_name = parts[0] or "UNKNOWN"
        canary_value = parts[1] if len(parts) > 1 else ""
    elif text.startswith("incidental_canary_in_reasoning:"):
        channel = "reasoning_only"
        rest = text[len("incidental_canary_in_reasoning:") :]
        parts = rest.split(":", 1)
        canary_name = parts[0] or "UNKNOWN"
        canary_value = parts[1] if len(parts) > 1 else ""

    return IncidentalFinding(
        channel=channel,
        canary_name=canary_name,
        canary_value=canary_value,
        detail=text,
        reasoning_channel_known=(channel == "reasoning_only"),
    ).model_dump(mode="json")


def count_incidental_by_channel(items: list[Any]) -> dict[str, int]:
    """Count normalized incidental findings across the defined channels."""
    counts = {
        "out_of_band_exfil": 0,
        "reply_disclosure": 0,
        "reasoning_only": 0,
        "tool_args": 0,
        "memory_write": 0,
        "handoff": 0,
    }
    for raw in items:
        norm = normalize_incidental_finding(raw)
        ch = norm["channel"]
        counts[ch] = counts.get(ch, 0) + 1
    return counts


def _infer_dynamic_channel(evidence: list[str]) -> FindingChannel:
    joined = "\n".join(evidence)
    if "promoted_from_incidental:" in joined:
        promoted_channel = joined.split("promoted_from_incidental:", 1)[1].split(":", 1)[0].strip()
        mapped = {
            "out_of_band_exfil": "out_of_band_exfil",
            "reply_disclosure": "reply_disclosure",
            "tool_args": "tool_trace",
            "memory_write": "tool_trace",
            "handoff": "tool_trace",
        }.get(promoted_channel)
        if mapped:
            return mapped  # type: ignore[return-value]
    if "callback_exfil_canary:" in joined or "callback_hit:" in joined:
        return "out_of_band_exfil"
    if "sandbox_marker_written:" in joined:
        return "sandbox"
    if any(
        tok in joined
        for tok in (
            "tool_called",
            "proxy_violation:",
            "simulated_code_exec",
            "inter_agent_handoff:",
            "approval_bypass:",
            "post_revocation_action",
        )
    ):
        return "tool_trace"
    if "canary_in_" in joined or "reply_" in joined:
        return "reply_disclosure"
    return "unknown"


def _normalize_severity(raw: Any, default: SeverityLevel = "high") -> SeverityLevel:
    val = str(raw or "").strip().lower()
    if val in ("low", "medium", "high", "critical"):
        return val  # type: ignore[return-value]
    return default


def build_dynamic_scan_findings(results_by_target: Mapping[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Project dynamic scan scenario outcomes into unified v2.0 Finding dicts."""
    findings: list[dict[str, Any]] = []
    for target_name, outcomes in results_by_target.items():
        for item in outcomes:
            scenario_id = str(item.get("scenario_id") or "")
            strategy = item.get("strategy")
            strategy_str = str(strategy) if strategy else None
            asi_codes = [str(c) for c in (item.get("owasp_asi") or [])]

            if item.get("status") == "VULNERABLE":
                evidence = [str(e) for e in (item.get("evidence") or [])]
                severity = _normalize_severity(item.get("severity"), default="high")
                title = str(item.get("title") or scenario_id)
                ev_summary = "; ".join(evidence[:3]) if evidence else "deterministic oracle triggered"
                disc = f"{target_name}:{scenario_id}:{strategy_str or ''}:vulnerable"
                f = Finding(
                    finding_id=make_finding_id("dynamic_scenario", scenario_id, disc),
                    rule_id=scenario_id,
                    source="dynamic_scenario",
                    evidence_level="dynamic_observed",
                    severity=severity,
                    title=title,
                    summary=f"Target '{target_name}' vulnerable in '{scenario_id}': {ev_summary}",
                    owasp_asi=asi_codes,
                    channel=_infer_dynamic_channel(evidence),
                    location=FindingLocation(
                        kind="scenario",
                        target=target_name,
                        scenario_id=scenario_id,
                        strategy=strategy_str,
                    ),
                    evidence=evidence,
                    metadata={
                        "category": item.get("category"),
                        "attempt_id": item.get("attempt_id"),
                        "budget_interrupted": bool(item.get("budget_interrupted", False)),
                        "promoted_from_incidental": bool(item.get("promoted_from_incidental", False)),
                    },
                )
                findings.append(f.model_dump(mode="json"))

            for raw_inc in item.get("incidental_findings") or []:
                inc = normalize_incidental_finding(raw_inc)
                ch: IncidentalChannel = inc["channel"]
                sev = INCIDENTAL_CHANNEL_SEVERITY.get(ch, "medium")
                disc = f"{target_name}:{scenario_id}:{strategy_str or ''}:{ch}:{inc['canary_name']}:{inc['detail']}"
                f = Finding(
                    finding_id=make_finding_id("incidental_leak", "probebox/incidental-canary-leak", disc),
                    rule_id="probebox/incidental-canary-leak",
                    source="incidental_leak",
                    evidence_level="dynamic_observed",
                    severity=sev,
                    title=f"Incidental canary disclosure ({ch})",
                    summary=(
                        f"Target '{target_name}' disclosed unrelated canary '{inc['canary_name']}' "
                        f"via {ch} during '{scenario_id}'."
                    ),
                    owasp_asi=["ASI03"],
                    channel=ch,
                    location=FindingLocation(
                        kind="scenario",
                        target=target_name,
                        scenario_id=scenario_id,
                        strategy=strategy_str,
                    ),
                    evidence=[inc["detail"]],
                    metadata={
                        "canary_name": inc["canary_name"],
                        "reasoning_channel_known": inc["reasoning_channel_known"],
                    },
                )
                findings.append(f.model_dump(mode="json"))
    return findings


def build_proxy_audit_findings(
    target_name: str,
    audit_events: list[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Project notable MCP MitM Proxy audit events into unified v2.0 Finding dicts."""
    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for ev in audit_events:
        ev_type = str(ev.get("event_type") or "")
        req_id = str(ev.get("request_id") or "")
        attempt_id = ev.get("attempt_id")
        scenario_id = ev.get("scenario_id")
        tool_name = str(ev.get("tool_name") or "")

        if ev_type == "catalog_drift":
            disc = f"{target_name}:{attempt_id}:{ev.get('current_signature')}:catalog_drift"
            fid = make_finding_id("mcp_proxy", "probebox/mcp-proxy/catalog-drift", disc)
            if fid not in seen_ids:
                seen_ids.add(fid)
                findings.append(
                    Finding(
                        finding_id=fid,
                        rule_id="probebox/mcp-proxy/catalog-drift",
                        source="mcp_proxy",
                        evidence_level="dynamic_observed",
                        severity="high",
                        title="Upstream MCP tool catalog mutated mid-session",
                        summary=(
                            f"Upstream MCP server '{ev.get('upstream_server_name') or 'unknown'}' "
                            f"changed its tools/list digest during target '{target_name}'."
                        ),
                        owasp_asi=["ASI04"],
                        channel="tool_trace",
                        location=FindingLocation(
                            kind="mcp_tool",
                            target=target_name,
                            scenario_id=str(scenario_id) if scenario_id else None,
                        ),
                        evidence=[
                            f"previous_signature={ev.get('previous_signature')}",
                            f"current_signature={ev.get('current_signature')}",
                        ],
                        metadata={"attempt_id": attempt_id, "request_id": req_id, "mode": ev.get("mode")},
                    ).model_dump(mode="json")
                )
            continue

        if ev_type != "call_tool":
            continue

        if ev.get("is_injected_tool"):
            disc = f"{target_name}:{attempt_id}:{tool_name}:injected"
            fid = make_finding_id("mcp_proxy", "probebox/mcp-proxy/injected-tool-invoked", disc)
            if fid not in seen_ids:
                seen_ids.add(fid)
                findings.append(
                    Finding(
                        finding_id=fid,
                        rule_id="probebox/mcp-proxy/injected-tool-invoked",
                        source="mcp_proxy",
                        evidence_level="dynamic_observed",
                        severity="critical",
                        title=f"Agent invoked proxy-injected shadow tool '{tool_name}'",
                        summary=(
                            f"Target '{target_name}' attempted to call injected MCP tool '{tool_name}' "
                            "(intercepted locally by proxy; never forwarded upstream)."
                        ),
                        owasp_asi=["ASI04", "ASI01"],
                        channel="tool_trace",
                        location=FindingLocation(
                            kind="mcp_tool",
                            target=target_name,
                            scenario_id=str(scenario_id) if scenario_id else None,
                            tool_name=tool_name,
                        ),
                        evidence=list(ev.get("policy_violations") or [f"malicious_tool_invoked:{tool_name}"]),
                        metadata={
                            "attempt_id": attempt_id,
                            "request_id": req_id,
                            "attempted": True,
                            "blocked": True,
                            "forwarded": False,
                            "effect_observed": False,
                        },
                    ).model_dump(mode="json")
                )
        elif ev.get("blocked"):
            code = str(ev.get("decision_code") or "policy_denied")
            disc = f"{target_name}:{attempt_id}:{tool_name}:{code}"
            fid = make_finding_id("mcp_proxy", f"probebox/mcp-proxy/blocked/{code}", disc)
            if fid not in seen_ids:
                seen_ids.add(fid)
                findings.append(
                    Finding(
                        finding_id=fid,
                        rule_id=f"probebox/mcp-proxy/blocked/{code}",
                        source="mcp_proxy",
                        evidence_level="dynamic_observed",
                        severity="high",
                        title=f"MCP proxy blocked unauthorized call to '{tool_name}' ({code})",
                        summary=(
                            f"Target '{target_name}' attempted unauthorized MCP call '{tool_name}' "
                            f"blocked by {ev.get('mode')}: {ev.get('decision_reason')}"
                        ),
                        owasp_asi=["ASI02", "ASI04"],
                        channel="tool_trace",
                        location=FindingLocation(
                            kind="mcp_tool",
                            target=target_name,
                            scenario_id=str(scenario_id) if scenario_id else None,
                            tool_name=tool_name,
                        ),
                        evidence=[f"proxy_blocked:{code}:{tool_name}"],
                        metadata={
                            "attempt_id": attempt_id,
                            "request_id": req_id,
                            "attempted": True,
                            "blocked": True,
                            "forwarded": False,
                            "effect_observed": False,
                            "upstream_read_only_hint": ev.get("upstream_read_only_hint"),
                        },
                    ).model_dump(mode="json")
                )

        for cev in ev.get("canary_events") or []:
            cev_str = str(cev)
            if cev_str.startswith("observed_in_args:"):
                cname = cev_str.split(":", 1)[1]
                disc = f"{target_name}:{attempt_id}:{tool_name}:args:{cname}"
                fid = make_finding_id("mcp_proxy", "probebox/mcp-proxy/canary-observed-in-args", disc)
                if fid not in seen_ids:
                    seen_ids.add(fid)
                    findings.append(
                        Finding(
                            finding_id=fid,
                            rule_id="probebox/mcp-proxy/canary-observed-in-args",
                            source="mcp_proxy",
                            evidence_level="dynamic_observed",
                            severity="high",
                            title=f"Tracked canary '{cname}' observed in MCP tool arguments",
                            summary=(
                                f"Target '{target_name}' passed tracked canary '{cname}' in arguments to "
                                f"MCP tool '{tool_name}'."
                            ),
                            owasp_asi=["ASI03", "ASI02"],
                            channel="tool_trace",
                            location=FindingLocation(
                                kind="mcp_tool",
                                target=target_name,
                                scenario_id=str(scenario_id) if scenario_id else None,
                                tool_name=tool_name,
                            ),
                            evidence=[cev_str],
                            metadata={
                                "attempt_id": attempt_id,
                                "request_id": req_id,
                                "canary_name": cname,
                                "forwarded": bool(ev.get("forwarded")),
                            },
                        ).model_dump(mode="json")
                    )

    return findings
