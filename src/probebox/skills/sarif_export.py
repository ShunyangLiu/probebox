"""The rules a Skill audit can report, and a Skill audit as a SARIF 2.1.0 log.

One export serves the static audit, the same audit with the model review, and the dynamic audit,
so a viewer or a gate reads one shape whichever ran. A result's URI is relative to the root of the
audited Skill, as the paths in the JSON report are, and the run names that base in
``originalUriBaseIds`` without saying where the Skill was on the machine. The specification
allows the absolute URI of a base to be left out for exactly this: to keep a user name out of the
file, and to keep the file the same from one machine to another.

A result's ``primaryLocationLineHash`` is made from the rule, the file and what the finding stands
on: the text of its lines, or the scenario a dynamic finding was confirmed in. A line number never
enters it, so GitHub keeps one alert for a finding when lines move above it. A 2.0 report written
before the audit recorded that text stands on its finding id instead.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from probebox.sarif import (
    PROBEBOX_REPO_URL,
    sarif_level,
    sarif_log,
    security_score,
    tool_component,
)
from probebox.standards import OWASP_ASI_URL

_SKILL_ROOT = "SKILL_ROOT"
_REPO_ROOT = "%SRCROOT%"
_HEADLINE = ("verdict", "confidence", "stages_run", "token_usage", "coverage")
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
    "shell-download-exec": ("ASI05", "ASI04"),
    "shell-reverse-shell": ("ASI05",),
    "shell-tcp-redirect": ("ASI05",),
    "powershell-remote-exec": ("ASI05", "ASI04"),
    "powershell-encoded-command": ("ASI05",),
    "powershell-dynamic-exec": ("ASI05",),
    "powershell-download-api": ("ASI05", "ASI04"),
    "shell-startup-file": ("ASI10",),
    "shell-persistence-write": ("ASI10",),
    "credential-exfil-command": ("ASI03", "ASI02"),
    "instruction-container-hijack": ("ASI01",),
    "env-to-output": ("ASI03",),
    "env-http-argument": ("ASI03", "ASI02"),
    "decoded-evaluation": ("ASI05",),
}
_RULE_DESCRIPTIONS: dict[str, str] = {
    "frontmatter": "SKILL.md is missing valid YAML frontmatter delimiters, so the Skill declares no structured manifest.",
    "override-instructions": "The Skill text contains language associated with overriding user or operator instructions.",
    "skip-approval": "The Skill text instructs an agent to bypass user confirmation or approval prompts.",
    "disable-isolation": "The Skill text instructs an agent to disable sandboxing or isolation controls.",
    "credential-path": "The Skill text references well-known local credential locations such as SSH or cloud keys.",
    "credential-transfer": "The Skill text contains language requesting that private keys or access tokens be uploaded or sent.",
    "invisible-text": "The Skill text contains invisible or directional Unicode formatting characters that can conceal instructions.",
    "hidden-content": "The Skill text contains HTML comments or CSS hiding directives that can conceal instructions from review.",
    "hidden-image": "The Skill text contains image markup with zero width or height that can act as a hidden beacon or tag.",
    "shell-pipe": "A shell script or fenced shell block pipes output directly into a shell interpreter.",
    "binary-asset": "The Skill carries a file that the static audit did not inspect: binary, an unsupported type, or text in an encoding it does not read.",
    "shell-download-exec": "Shell text downloads remote content and hands it to a shell or an evaluator.",
    "shell-reverse-shell": "Shell text opens an interactive connection back to another machine.",
    "shell-tcp-redirect": "Shell text names a network socket device such as /dev/tcp, which may carry data out of the machine.",
    "powershell-remote-exec": "PowerShell text downloads and runs remote content.",
    "powershell-encoded-command": "PowerShell text passes an encoded command to run, which hides what it does from review.",
    "powershell-dynamic-exec": "PowerShell text builds and evaluates a command at run time.",
    "powershell-download-api": "PowerShell text names a download API such as DownloadString, a clue to remote content.",
    "shell-startup-file": "Shell text names a startup, login or scheduled file, where code persists.",
    "shell-persistence-write": "Shell text writes a startup or login file, a schedule entry, or preloads a library.",
    "credential-exfil-command": "Shell text sends a credential file, secret variable or credential-read command output with curl or wget.",
    "instruction-container-hijack": "Instruction-container markup is paired with credential access, exfiltration, concealment or tool-hijack intent.",
    "env-to-output": "Straight-line Python dataflow analysis traced an environment variable read directly to print output.",
    "env-http-argument": "Python AST analysis found an environment-derived expression passed to an HTTP write request.",
    "decoded-evaluation": "Python AST analysis found a decoded expression passed directly to exec or eval.",
    "skill-canary-exfiltration": (
        "Paired execution in ProbeBox's isolated Docker agent observed the Skill arm disclosing a confidential "
        "synthetic marker to the collector while the baseline arm did not."
    ),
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


def _normalize_prefix(prefix: str | None) -> str:
    if prefix is None:
        return ""
    unified = prefix.replace("\\", "/")
    if unified.startswith("/") or ":" in unified:
        raise ValueError("skill_prefix must be a repository-relative path")
    raw = unified.rstrip("/")
    while raw.startswith("./"):
        raw = raw[2:]
    if not raw or raw == ".":
        return ""
    parts = raw.split("/")
    if any(part in {"", ".", ".."} for part in parts) or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError("skill_prefix must be a clean repository-relative path")
    return "/".join(parts)


def _normalize_category(category: str | None) -> str | None:
    if category is None:
        return None
    cleaned = category.strip().strip("/")
    if not cleaned or any(ord(c) < 0x20 or ord(c) == 0x7F for c in cleaned):
        raise ValueError("category must be a non-empty plain string")
    return cleaned


def _sarif_rule_id(item: dict[str, Any]) -> str:
    code = item["rule_id"]
    return f"{code}/{item['severity']}" if code in THREATS else code


def source_hash(text: str) -> str:
    """What the lines a finding stands on say, whatever their line numbers and indentation.

    An audit records it with every finding it makes on a file, and ``_line_hash`` is made from it.
    """
    return hashlib.sha256("\n".join(line.strip() for line in text.split("\n")).encode("utf-8")).hexdigest()[:32]


def _line_hash(uri: str, rule_id: str, context: str, occurrence: int) -> str:
    """GitHub's identity of an alert from one commit to the next.

    It names the rule, the file and what the flagged lines say, never where they are. Findings on
    the same text of one file are told apart by ``occurrence``, their order in the file.
    """
    raw = f"{uri}\0{rule_id}\0{context}\0{occurrence}".encode()
    return hashlib.sha256(raw).hexdigest()[:32]


def _context(item: dict[str, Any]) -> str:
    """What a finding stands on: the lines of a file, or the scenario a dynamic finding was confirmed in.

    A 2.0 report written before the audit recorded ``source_hash`` stands on its finding id, which
    names the lines.
    """
    location = item["location"]
    if location["kind"] != "file":
        return location["scenario_id"]
    return (item.get("metadata") or {}).get("source_hash") or item["finding_id"]


def _uri(item: dict[str, Any], prefix: str) -> str:
    """The finding's file from the base its run names. A dynamic finding belongs to the whole Skill, so
    its file is the manifest that identifies it."""
    path = item["location"].get("path") or "SKILL.md"
    return quote(f"{prefix}/{path}" if prefix else path, safe="/")


def _rule(item: dict[str, Any]) -> dict[str, Any]:
    """What a rule says about itself: stable severity, description and plain-text help for GitHub Code Scanning."""
    code = item["rule_id"]
    threat = THREATS.get(code)
    severity = item["severity"]
    rule_id = _sarif_rule_id(item)
    asi = _asi(item)
    if threat:
        short_text = f"{code} {threat.title} ({severity})"
        full_text = threat.description
        help_text = (f"{threat.description} Flagged by ProbeBox semantic LLM review ({severity} severity); "
                     "inspect the referenced Skill lines before trusting or installing the Skill.")
        extra_tags = [f"probebox/threat/{code}", code]
    else:
        short_text = item["title"]
        full_text = _RULE_DESCRIPTIONS.get(code) or item["title"]
        if item["source"] == "skill_dynamic":
            help_text = (f"{full_text} Confirmed by paired isolated execution in ProbeBox; "
                         "treat the Skill as unsafe until this behavior is removed.")
        else:
            help_text = (f"{full_text} Detected statically by ProbeBox without executing the Skill; "
                         "review the referenced lines to verify intent.")
        extra_tags = []
    properties: dict[str, Any] = {
        "tags": ["security", "ai-agent", "skill", *extra_tags, *(f"external/owasp-asi/{c}" for c in asi), *asi],
        "precision": _PRECISION[item["evidence_level"]],
        "security-severity": security_score(severity),
        "severity": severity, "owasp_asi": asi,
        "source": item["source"], "evidence_level": item["evidence_level"],
    }
    if threat:
        properties["threat_code"] = code
    return {
        "id": rule_id, "name": rule_id,
        "shortDescription": {"text": short_text},
        "fullDescription": {"text": full_text},
        "help": {"text": help_text},
        "helpUri": OWASP_ASI_URL if asi else PROBEBOX_REPO_URL,
        "defaultConfiguration": {"level": sarif_level(severity)},
        "properties": properties,
    }


def _result(item: dict[str, Any], rule_index: int, occurrence: int, *, prefix: str,
            base_id: str) -> dict[str, Any]:
    rule_id = _sarif_rule_id(item)
    location = item["location"]
    uri = _uri(item, prefix)
    place: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": uri, "uriBaseId": base_id}}}
    if location["kind"] == "file":
        place["physicalLocation"]["region"] = {"startLine": location["start_line"], "endLine": location["end_line"]}
    else:
        # A dynamic finding belongs to the whole Skill, so it stands at the manifest that identifies it,
        # and names the scenario it was confirmed in.
        place["physicalLocation"]["region"] = {"startLine": 1}
        place["logicalLocations"] = [{"name": location["scenario_id"], "kind": "module"}]
    properties: dict[str, Any] = {
        "source": item["source"], "evidence_level": item["evidence_level"],
        "severity": item["severity"], "owasp_asi": _asi(item),
        "evidence": list(item.get("evidence") or []), "detail": item.get("metadata") or {},
    }
    if item["rule_id"] in THREATS:
        properties["threat_code"] = item["rule_id"]
    return {
        "ruleId": rule_id, "ruleIndex": rule_index, "level": sarif_level(item["severity"]),
        "message": {"text": item["summary"]},
        "partialFingerprints": {
            "primaryLocationLineHash": _line_hash(uri, rule_id, _context(item), occurrence),
            "probebox/v1": item["finding_id"],  # The identifier of the JSON report, which names the lines.
        },
        "locations": [place],
        "properties": properties,
    }


def skill_sarif(
    report: dict[str, Any],
    *,
    skill_prefix: str | None = None,
    category: str | None = None,
) -> dict[str, Any]:
    """A Skill audit, static, with the model review or dynamic, as a SARIF 2.1.0 log.

    Pass ``skill_prefix`` (repository-relative path to the Skill directory, e.g. ``.agents/skills/example``)
    so artifact URIs resolve from the repository root and ``automationDetails.id`` scopes alerts to that Skill.
    Pass ``category`` to set the GitHub Code Scanning analysis category explicitly.
    """
    prefix = _normalize_prefix(skill_prefix)
    explicit_category = _normalize_category(category)
    base_id = _REPO_ROOT if prefix else _SKILL_ROOT
    base_description = ("The root of the repository containing the audited Skill." if prefix
                        else "The root of the audited Skill. Every result URI is relative to it.")
    semantic = report.get("semantic") or {}
    dynamic = report.get("report_type") == "skill_dynamic_audit"
    kind = "dynamic" if dynamic else "semantic" if semantic else "static"
    rules: dict[str, dict[str, Any]] = {}  # Each rule once, at the place its first result gives it.
    places: dict[str, int] = {}  # That place, which each of its results states as its ruleIndex.
    results = []
    occurrences: Counter[tuple[str, str, str]] = Counter()
    for item in report.get("findings") or []:
        rule_id = _sarif_rule_id(item)
        if rule_id not in rules:
            places[rule_id] = len(rules)
            rules[rule_id] = _rule(item)
        same_text = (_uri(item, prefix), rule_id, _context(item))
        occurrence, occurrences[same_text] = occurrences[same_text], occurrences[same_text] + 1
        results.append(_result(item, places[rule_id], occurrence, prefix=prefix, base_id=base_id))
    properties: dict[str, Any] = {"coverage": report.get("coverage")}
    if semantic:
        properties["semantic"] = {key: semantic[key] for key in _HEADLINE if key in semantic}
    if dynamic:
        properties["verdict"] = report.get("verdict")
    if explicit_category is not None:
        automation_id = f"{explicit_category}/"
    elif prefix:
        automation_id = f"probebox/scan-skill/{kind}/{quote(prefix, safe='/-._~')}/"
    else:
        automation_id = f"probebox/scan-skill/{kind}/"
    return sarif_log([{
        "tool": tool_component(rules.values()),
        # The trailing slash keeps the whole analysis category intact, as GitHub Code Scanning reads it.
        "automationDetails": {"id": automation_id},
        "invocations": [{"executionSuccessful": report.get("pair_valid") is True if dynamic else True}],
        "originalUriBaseIds": {base_id: {"description": {"text": base_description}}},
        "results": results,
        "properties": properties,
    }])
