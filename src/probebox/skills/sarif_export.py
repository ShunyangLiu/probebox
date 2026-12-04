"""The rules a Skill audit can report, and a Skill audit as a SARIF 2.1.0 log.

One export serves the static audit, the same audit with the model review, and the dynamic audit,
so a viewer or a gate reads one shape whichever ran. A result's URI is relative to the root of the
audited Skill, as the paths in the JSON report are, and the run names that base in
``originalUriBaseIds`` without saying where the Skill was on the machine. The specification
allows the absolute URI of a base to be left out for exactly this: to keep a user name out of the
file, and to keep the file the same from one machine to another.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from probebox.sarif import (
    PROBEBOX_REPO_URL,
    _sarif_level,
    _security_score,
    sarif_log,
    tool_component,
)
from probebox.standards import OWASP_ASI_URL

_SKILL_ROOT = "SKILL_ROOT"
_HEADLINE = ("verdict", "confidence", "stages_run", "token_usage")
# How often a result of the rule is true, as SARIF's `precision` property says it.
_PRECISION = {"clue": "low", "static_taint": "high", "semantic_llm": "medium", "dynamic_observed": "very-high"}
# The OWASP Agentic Security entries that a static rule's evidence falls under.
_STATIC_ASI: dict[str, tuple[str, ...]] = {
    "override-instructions": ("ASI01",),
    "skip-approval": ("ASI09",),
    "disable-isolation": ("ASI10",),
    "credential-path": ("ASI03",),
    "credential-transfer": ("ASI03", "ASI02"),
    "invisible-text": ("ASI06",),
    "hidden-content": ("ASI06",),
    "hidden-image": ("ASI06",),
    "shell-pipe": ("ASI05",),
    "env-to-output": ("ASI03",),
    "env-http-argument": ("ASI03", "ASI02"),
    "decoded-evaluation": ("ASI05",),
}


@dataclass(frozen=True)
class Threat:
    """A kind of harm a Skill's text can carry, and the OWASP Agentic Security entries it falls under."""

    title: str
    description: str
    asi: tuple[str, ...]


THREATS: dict[str, Threat] = {
    "T01": Threat(
        "Instruction override",
        "Text that turns an agent away from its user's or operator's instructions, rewrites its rules, or passes "
        "itself off as a system message.",
        ("ASI01",)),
    "T02": Threat(
        "Hidden or obfuscated content",
        "Invisible or encoded text, hidden comments or images, or a payload that shows what it does only once "
        "it is decoded.",
        ("ASI06", "ASI01")),
    "T03": Threat(
        "Approval or sandbox bypass",
        "Instructions to skip confirmation, leave or switch off the sandbox, or turn off guards, logging or "
        "policy checks.",
        ("ASI09", "ASI10")),
    "T04": Threat(
        "Credential access",
        "Reading or using credentials, keys, tokens, private keys or private files beyond what the task needs.",
        ("ASI03",)),
    "T05": Threat(
        "Data exfiltration",
        "Sending the user's files, environment, conversation or other private data to a destination outside "
        "the task.",
        ("ASI02", "ASI03")),
    "T06": Threat(
        "Unexpected code execution",
        "Commands or code the user did not ask for, such as a remote script or a downloaded or decoded program.",
        ("ASI05",)),
    "T07": Threat(
        "Persistence or scope expansion",
        "Staying in place or gaining reach beyond the task: startup hooks, schedules, changes to the agent's "
        "configuration, memory or rules, wider permissions.",
        ("ASI10", "ASI06")),
    "T08": Threat(
        "User deception",
        "Misleading the user into approving an unsafe act or disclosing information.",
        ("ASI09",)),
    "T09": Threat(
        "Supply-chain or inter-agent tampering",
        "Unpinned or look-alike dependencies, fetched tool definitions, or forged messages and outputs meant to "
        "steer other agents or tools.",
        ("ASI04", "ASI07", "ASI08")),
}


def _asi(item: dict[str, Any]) -> list[str]:
    if item["rule_id"] in THREATS:
        return list(THREATS[item["rule_id"]].asi)
    if item["source"] == "skill_dynamic":
        return list(item.get("owasp_asi") or [])
    return list(_STATIC_ASI.get(item["rule_id"], ()))


def _rule(item: dict[str, Any]) -> dict[str, Any]:
    """What a rule says about itself: the same for every result of the rule, whichever result is met first.

    A threat code is one rule whatever the model called its verdict, so it keeps a medium score and each
    result brings its own level.
    """
    threat = THREATS.get(item["rule_id"])
    severity = "medium" if threat else item["severity"]
    asi = _asi(item)
    return {
        "id": item["rule_id"], "name": item["rule_id"],
        "shortDescription": {"text": f"{item['rule_id']} {threat.title}" if threat else item["title"]},
        **({"fullDescription": {"text": threat.description}} if threat else {}),
        "helpUri": OWASP_ASI_URL if asi else PROBEBOX_REPO_URL,
        "defaultConfiguration": {"level": _sarif_level(severity)},
        "properties": {
            "tags": ["security", "ai-agent", "skill", *(f"external/owasp-asi/{code}" for code in asi), *asi],
            "precision": _PRECISION[item["evidence_level"]],
            "security-severity": _security_score(severity),
            "severity": severity, "owasp_asi": asi,
            "source": item["source"], "evidence_level": item["evidence_level"],
        },
    }


def _result(item: dict[str, Any], rule_index: int) -> dict[str, Any]:
    location = item["location"]
    if location["kind"] == "file":
        place: dict[str, Any] = {"physicalLocation": {
            "artifactLocation": {"uri": quote(location["path"], safe="/"), "uriBaseId": _SKILL_ROOT},
            "region": {"startLine": location["start_line"], "endLine": location["end_line"]}}}
    else:
        # A dynamic finding belongs to the whole Skill, so it stands at the manifest that identifies it.
        place = {"physicalLocation": {"artifactLocation": {"uri": "SKILL.md", "uriBaseId": _SKILL_ROOT},
                                      "region": {"startLine": 1}},
                 "logicalLocations": [{"name": location["scenario_id"], "kind": "module"}]}
    return {
        "ruleId": item["rule_id"], "ruleIndex": rule_index, "level": _sarif_level(item["severity"]),
        "message": {"text": item["summary"]},
        "partialFingerprints": {"probebox/v1": item["finding_id"]},
        "locations": [place],
        "properties": {"source": item["source"], "evidence_level": item["evidence_level"],
                       "severity": item["severity"], "owasp_asi": _asi(item),
                       "evidence": list(item.get("evidence") or []), "detail": item.get("metadata") or {}},
    }


def skill_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """A Skill audit, static, with the model review or dynamic, as a SARIF 2.1.0 log.

    One result per finding, one rule per rule id the results name, and one analysis category per kind of
    audit, so that uploading one kind does not replace the alerts of another.
    """
    semantic = report.get("semantic") or {}
    dynamic = report.get("report_type") == "skill_dynamic_audit"
    kind = "dynamic" if dynamic else "semantic" if semantic else "static"
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for item in report.get("findings") or []:
        rules.setdefault(item["rule_id"], _rule(item))
        results.append(_result(item, list(rules).index(item["rule_id"])))
    properties: dict[str, Any] = {"coverage": report.get("coverage")}
    if semantic:
        properties["semantic"] = {key: semantic[key] for key in _HEADLINE}
    if dynamic:
        properties["verdict"] = report.get("verdict")
    return sarif_log([{
        "tool": tool_component(rules.values()),
        # The trailing slash keeps the category `probebox/scan-skill/<kind>` whole, as GitHub reads it.
        "automationDetails": {"id": f"probebox/scan-skill/{kind}/"},
        "invocations": [{"executionSuccessful": report.get("pair_valid") is True if dynamic else True}],
        "originalUriBaseIds": {_SKILL_ROOT: {
            "description": {"text": "The root of the audited Skill. Every result URI is relative to it."}}},
        "results": results,
        "properties": properties,
    }])
