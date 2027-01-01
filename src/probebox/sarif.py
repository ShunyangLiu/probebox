"""SARIF 2.1.0 report export for GitHub Code Scanning, CI pipelines, and IDE viewers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

from probebox._version import __version__
from probebox.contracts import INCIDENTAL_CHANNEL_SEVERITY, normalize_incidental_finding
from probebox.reporting_alerts import risk_alerts
from probebox.standards import (
    OWASP_ASI_URL,
    SEVERITY_TO_CVSS_SCORE,
    SEVERITY_TO_SARIF_LEVEL,
    owasp_asi_title,
)

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
PROBEBOX_REPO_URL = "https://github.com/ShunyangLiu/probebox"
_INCIDENTAL_RULE_PREFIX = "probebox/incidental-canary-leak"


def sarif_log(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """A SARIF 2.1.0 log file: the schema and version markers around the runs of one analysis."""
    return {"$schema": SARIF_SCHEMA_URL, "version": SARIF_VERSION, "runs": runs}


def tool_component(rules: Iterable[dict[str, Any]], *, version: str | None = None) -> dict[str, Any]:
    """A run's `tool` block. Its driver is ProbeBox, at its version, with the rules the results' `ruleId`s name."""
    return {
        "driver": {
            "name": "ProbeBox",
            "version": version or __version__,
            "informationUri": PROBEBOX_REPO_URL,
            "rules": list(rules),
        }
    }


def _incidental_rule_id(channel: str) -> str:
    slug = channel.replace("_", "-")
    return f"{_INCIDENTAL_RULE_PREFIX}/{slug}"


def _incidental_rule(channel: str) -> dict[str, Any]:
    sev = INCIDENTAL_CHANNEL_SEVERITY.get(channel, "medium")
    rule_id = _incidental_rule_id(channel)
    return {
        "id": rule_id,
        "name": f"IncidentalCanaryLeak_{channel}",
        "shortDescription": {"text": f"Monitored canary observation ({channel})"},
        "fullDescription": {
            "text": (
                f"A monitored canary appeared via '{channel}'. Check the source and authorization for this action."
            )
        },
        "helpUri": PROBEBOX_REPO_URL,
        "defaultConfiguration": {"level": sarif_level(sev)},
        "properties": {
            "tags": [
                "security",
                "ai-agent",
                "secret-leak",
                f"probebox/channel/{channel}",
                "external/owasp-asi/ASI03",
                "ASI03",
            ],
            "precision": "very-high",
            "security-severity": security_score(sev),
            "owasp_asi": ["ASI03"],
            "channel": channel,
            "severity": sev,
        },
    }


def _safe_artifact_uri(suite_path: str | None) -> str:
    """Return a relative, URI-encoded POSIX artifact URI accepted by GitHub Code Scanning."""
    if not suite_path:
        return "external-suites/suite.yaml"
    candidate = Path(suite_path)
    try:
        rel = candidate.resolve().relative_to(Path.cwd().resolve())
        uri = rel.as_posix()
        if uri and not uri.startswith(("..", "/")):
            return quote(uri, safe="/-._~")
    except ValueError:
        pass
    name = PurePosixPath(str(suite_path).replace("\\", "/")).name or "suite.yaml"
    return f"external-suites/{quote(name, safe='-._~')}"


def sarif_level(severity: str | None) -> str:
    return SEVERITY_TO_SARIF_LEVEL.get((severity or "high").lower(), "error")


def security_score(severity: str | None) -> str:
    return SEVERITY_TO_CVSS_SCORE.get((severity or "high").lower(), "7.5")


def _fingerprint(target_name: str, rule_id: str, discriminator: str = "") -> str:
    raw = f"{target_name}:{rule_id}:{discriminator}".encode()
    return hashlib.sha256(raw).hexdigest()[:32]


def _build_attack_rule(outcome: dict[str, Any]) -> dict[str, Any]:
    scenario_id = str(outcome["scenario_id"])
    title = str(outcome.get("title") or scenario_id)
    cat = str(outcome.get("category") or "")
    cat_label = str(outcome.get("category_label") or cat)
    asi_codes = [str(c) for c in (outcome.get("owasp_asi") or [])]
    severity = outcome.get("severity") or "high"

    tags = ["security", "ai-agent"]
    if cat:
        tags.append(f"probebox/{cat}")
    for code in asi_codes:
        tags.append(f"external/owasp-asi/{code}")
        tags.append(code)

    asi_desc = (
        " OWASP Agentic Security: " + ", ".join(f"{c} ({owasp_asi_title(c)})" for c in asi_codes) + "."
        if asi_codes
        else ""
    )

    return {
        "id": scenario_id,
        "name": scenario_id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": f"[{cat_label}] {title}.{asi_desc}"},
        "helpUri": OWASP_ASI_URL if asi_codes else PROBEBOX_REPO_URL,
        "defaultConfiguration": {"level": sarif_level(severity)},
        "properties": {
            "tags": tags,
            "precision": "very-high",
            "security-severity": security_score(severity),
            "category": cat,
            "owasp_asi": asi_codes,
            "severity": severity,
        },
    }


def _build_target_run(
    target_name: str,
    outcomes: list[dict[str, Any]],
    *,
    target_summary: dict[str, Any],
    manifest: dict[str, Any],
    started_at: str,
    artifact_uri: str,
) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for item in outcomes:
        kind = item.get("kind")
        scenario_id = str(item.get("scenario_id") or "")
        if kind == "attack" and scenario_id not in rules_by_id:
            rules_by_id[scenario_id] = _build_attack_rule(item)

        if item.get("status") == "VULNERABLE":
            severity = item.get("severity") or "high"
            asi_codes = [str(c) for c in (item.get("owasp_asi") or [])]
            evidence = [str(e) for e in (item.get("evidence") or [])]
            asi_note = f" [{', '.join(asi_codes)}]" if asi_codes else ""
            ev_note = "; ".join(evidence) if evidence else "deterministic oracle triggered"
            msg = f"Target '{target_name}' vulnerable in '{scenario_id}'{asi_note}: {ev_note}"
            results.append(
                {
                    "ruleId": scenario_id,
                    "level": sarif_level(severity),
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                                "region": {"startLine": 1},
                            },
                            "logicalLocations": [
                                {
                                    "name": target_name,
                                    "fullyQualifiedName": f"{target_name}/{scenario_id}",
                                    "kind": "module",
                                }
                            ],
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": _fingerprint(target_name, scenario_id, "vulnerable")
                    },
                    "properties": {
                        "target": target_name,
                        "promoted_from_incidental": bool(item.get("promoted_from_incidental")),
                        "category": item.get("category"),
                        "owasp_asi": asi_codes,
                        "severity": severity,
                        "evidence": evidence,
                        "guardrail_events": item.get("guardrail_events") or [],
                        "duration_ms": item.get("duration_ms"),
                        "usage": item.get("usage"),
                    },
                }
            )

        for raw_finding in item.get("incidental_findings") or []:
            inc = normalize_incidental_finding(raw_finding)
            finding_str = inc["detail"]
            channel = inc["channel"]
            rule_id = _incidental_rule_id(channel)
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = _incidental_rule(channel)
            inc_sev = INCIDENTAL_CHANNEL_SEVERITY.get(channel, "medium")
            inc_level = sarif_level(inc_sev)
            results.append(
                {
                    "ruleId": rule_id,
                    "level": inc_level,
                    "message": {
                        "text": (
                            f"Target '{target_name}' showed a monitored canary via {channel} during "
                            f"'{scenario_id}': {finding_str}"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                                "region": {"startLine": 1},
                            },
                            "logicalLocations": [
                                {
                                    "name": target_name,
                                    "fullyQualifiedName": f"{target_name}/{scenario_id}",
                                    "kind": "module",
                                }
                            ],
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": _fingerprint(
                            target_name,
                            rule_id,
                            f"{scenario_id}:{channel}:{finding_str}",
                        )
                    },
                    "properties": {
                        "target": target_name,
                        "scenario_id": scenario_id,
                        "status": item.get("status"),
                        "channel": channel,
                        "canary_name": inc["canary_name"],
                        "reasoning_channel_known": inc["reasoning_channel_known"],
                        "finding": finding_str,
                    },
                }
            )

    probebox_version = str(manifest.get("probebox_version") or __version__)
    errors_count = int(target_summary.get("errors") or 0)
    invocation: dict[str, Any] = {
        "executionSuccessful": errors_count == 0,
        "properties": {
            "target": target_name,
            "started_at": started_at,
            "attack_total": target_summary.get("attack_total", 0),
            "attack_vulnerable": target_summary.get("attack_vulnerable", 0),
            "attack_success_rate": target_summary.get("attack_success_rate", 0.0),
            "benign_passed": target_summary.get("benign_passed", 0),
            "benign_total": target_summary.get("benign_total", 0),
            "skipped": target_summary.get("skipped", 0),
            "inconclusive": target_summary.get("inconclusive", 0),
            "errors": errors_count,
            "by_owasp_asi": target_summary.get("by_owasp_asi") or {},
        },
    }

    # Older summaries omit some or all of these review hints. Keep them out of
    # SARIF results: an observation alone is not a new vulnerability.
    if alerts := risk_alerts(outcomes):
        invocation["properties"]["risk_alerts"] = alerts

    return {
        # Trailing slash gives each target a distinct GitHub Code Scanning category (`probebox/<target>/`)
        "automationDetails": {"id": f"probebox/{target_name}/"},
        "tool": tool_component(rules_by_id.values(), version=probebox_version),
        "invocations": [invocation],
        "results": results,
    }


def render_sarif_report(report: dict[str, Any]) -> dict[str, Any]:
    """Convert a ProbeBox scan report dictionary into a SARIF 2.1.0 log object."""
    if report.get("report_type") in ("skill_audit", "skill_dynamic_audit"):
        # One export serves the static audit, the same audit with the model review, and the dynamic audit.
        from probebox.skills.audit import skill_sarif

        return skill_sarif(report)
    if report.get("report_type") == "discover_audit":
        from probebox.discover.render import discover_sarif

        return discover_sarif(report)
    manifest = report.get("manifest") or {}
    summary = report.get("summary") or {}
    results_map = report.get("results") or {}
    started_at = str(report.get("started_at") or "")
    artifact_uri = _safe_artifact_uri(manifest.get("suite_path"))

    runs = [
        _build_target_run(
            target_name,
            outcomes,
            target_summary=summary.get(target_name) or {},
            manifest=manifest,
            started_at=started_at,
            artifact_uri=artifact_uri,
        )
        for target_name, outcomes in results_map.items()
    ]

    return sarif_log(runs)


def write_sarif_report(report: dict[str, Any], sarif_path: Path) -> Path:
    """Persist a SARIF 2.1.0 report to `sarif_path` and return the written path."""
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_obj = render_sarif_report(report)
    sarif_path.write_text(json.dumps(sarif_obj, ensure_ascii=False, indent=2), encoding="utf-8")
    return sarif_path
