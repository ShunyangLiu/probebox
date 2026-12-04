"""A discovery report as a SARIF 2.1.0 log.

Every value in a report is already sanitized, and this view escapes it again on the way out, as
the other views do. A result's location is a URI relative to the search root it is under, named
by ``uriBaseId``; the run declares each base it uses in ``originalUriBaseIds``, so no URI carries
a ``$HOME/...`` label as if it were a path. With a baseline, each result says how it stands
against it (``baselineState``), and a finding that has disappeared since is reported as ``absent``.
A suppressed finding is reported with its ``suppressions``, not left out.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any
from urllib.parse import quote

from probebox.discover import cross_asset, hooks, servers

_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SAFE = "/-._~"
# The label of a root as a report shows it, and what to call the base it stands for.
_ROOTS = {"$HOME": ("HOME", "the user's home directory"),
          "$CWD": ("CWD", "the working directory that was scanned"),
          "$SYSTEM": ("SYSTEM", "the system-managed directories")}
# The three states a result has against a baseline. SARIF has none for a finding whose identity
# stayed and whose content changed: it is new to the baseline as far as a consumer is concerned.
_STATES = {"added": "new", "updated": "new"}


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(item) for item in value)
    if isinstance(value, dict):
        return ", ".join(f"{key}: {_text(item)}" for key, item in sorted(value.items()))
    return str(value)


def _sorted(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(items, key=lambda item: (_ORDER.get(item.get("severity"), 9), str(item.get("rule_id"))))


def _bases(report: dict[str, Any]) -> dict[str, tuple[str, str]]:
    """Every root label of the report as a base: its label as written, and the id of the base."""
    bases: dict[str, tuple[str, str]] = {}
    extra = 0
    for root in (report.get("scope") or {}).get("roots") or []:
        label = str(root).replace("\\", "/").rstrip("/")
        known = next((prefix for prefix in _ROOTS if label == prefix or label.startswith(prefix + "/")), None)
        if known is not None:
            bases[known] = _ROOTS[known]  # One base for the system directories, whatever their number.
        else:
            extra += 1
            bases[label] = (f"ROOT_{extra}", "a directory given with --root")
    return bases


def _base_uri(label: str) -> str:
    """The URI of a base: a label as a relative URI, a directory the operator named as a file URI."""
    if label.startswith("/") or re.match(r"[A-Za-z]:/", label):
        return "file://" + ("" if label.startswith("/") else "/") + quote(label, safe=_SAFE + "/") + "/"
    return quote(label, safe=_SAFE + "/") + "/"


def _artifact(label: str, bases: dict[str, tuple[str, str]], used: set[str]) -> dict[str, str]:
    """Where a finding points: a URI below the base of its root. The longest matching root wins, so
    a directory given with ``--root`` inside another root is named before the larger one."""
    for prefix in sorted(bases, key=len, reverse=True):
        base_id = bases[prefix][0]
        if label == prefix:
            used.add(base_id)
            return {"uri": ".", "uriBaseId": base_id}
        if label.startswith(prefix + "/"):
            used.add(base_id)
            return {"uri": quote(label[len(prefix) + 1:].replace("\\", "/"), safe=_SAFE), "uriBaseId": base_id}
    return {"uri": quote(label.replace("\\", "/"), safe=_SAFE)}  # A label that is under no root.


def _rule(rule_id: str, item: dict[str, Any]) -> dict[str, Any]:
    """What a rule says about itself, the same for every result of it: its title, what it means,
    and the level and security-severity of its most severe result."""
    from probebox.sarif import PROBEBOX_REPO_URL, _sarif_level, _security_score
    from probebox.standards import OWASP_ASI_URL

    fixed = {**servers.RULES, **hooks.RULES, **cross_asset.RULES}.get(rule_id)
    title, description, severity = fixed or (str(item.get("title") or rule_id), "", item.get("severity"))
    codes = [str(code).upper() for code in item.get("owasp_asi") or ()]
    return {
        "id": rule_id, "name": rule_id, "shortDescription": {"text": title},
        "helpUri": OWASP_ASI_URL if codes else PROBEBOX_REPO_URL,
        "defaultConfiguration": {"level": _sarif_level(severity)},
        "properties": {"tags": ["security", "ai-agent", *(f"external/owasp-asi/{code}" for code in codes), *codes],
                       "security-severity": _security_score(severity)},
        **({"help": {"text": description}} if description else {}),
    }


def _location(item: dict[str, Any], bases: dict[str, tuple[str, str]], used: set[str]) -> dict[str, Any]:
    where = item.get("location") or {}
    physical: dict[str, Any] = {"artifactLocation": _artifact(str(where.get("path") or ""), bases, used)}
    if where.get("kind") == "file" and where.get("start_line"):
        physical["region"] = {"startLine": where["start_line"], "endLine": where.get("end_line")}
    else:
        # A configuration file: the position within it is by index, not by line.
        return {"physicalLocation": physical, "logicalLocations": [
            {"fullyQualifiedName": _text((item.get("metadata") or {}).get("pointer")) or "file", "kind": "resource"}]}
    return {"physicalLocation": physical}


def _result(item: dict[str, Any], bases: dict[str, tuple[str, str]], used: set[str], rules: dict[str, dict[str, Any]],
            state: str | None) -> dict[str, Any]:
    from probebox.sarif import _sarif_level

    rule_id = str(item.get("rule_id"))
    rules.setdefault(rule_id, _rule(rule_id, item))
    metadata = item.get("metadata") or {}
    result: dict[str, Any] = {
        "ruleId": rule_id, "level": _sarif_level(item.get("severity")),
        "message": {"text": _text(item.get("summary"))},
        "partialFingerprints": {"probebox/v1": str(item.get("finding_id"))},
        "locations": [_location(item, bases, used)],
        "properties": {"source": item.get("source"), "evidence_level": item.get("evidence_level"),
                       "evidence": list(item.get("evidence") or []), "detail": metadata},
    }
    if state is not None:
        result["baselineState"] = state
    if suppression := item.get("suppression"):
        # kind "external": suppressed by what the operator asked for, not by a mark in a scanned file.
        # What the entry of a suppress file calls itself is its own name, not a GUID.
        accepted: dict[str, Any] = {"kind": "external", "status": "accepted",
                                    "justification": _text(suppression.get("reason")) or "Suppressed"}
        if suppression.get("id"):
            accepted["properties"] = {"id": str(suppression["id"])}
        result["suppressions"] = [accepted]
    return result


def _absent(removed: dict[str, Any], bases: dict[str, tuple[str, str]], used: set[str],
            rules: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """A finding the baseline held and this run did not produce, so that a consumer of the log can
    tell it from one that was never there."""
    if not removed.get("rule_id"):
        return None  # The baseline was cut short and no longer says what the finding was.
    item = {"rule_id": removed["rule_id"], "severity": removed.get("severity"), "finding_id": removed["finding_id"],
            "location": {"kind": "config", "path": removed.get("path")}, "metadata": {}}
    return {**_result(item, bases, used, rules, "absent"), "level": "none",
            "message": {"text": "In the baseline, and not found in this run."}}


def discover_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """A discovery report as a SARIF 2.1.0 log: one result per finding it holds, plus one per
    suppressed finding and one per finding the baseline held and this run did not. The run's
    properties say how many findings were produced in all, which a gate goes by."""
    from probebox import __version__
    from probebox.sarif import PROBEBOX_REPO_URL, SARIF_SCHEMA_URL, SARIF_VERSION

    bases = _bases(report)
    used: set[str] = set()
    rules: dict[str, dict[str, Any]] = {}
    findings = _sorted(report.get("findings") or [])
    results: list[dict[str, Any]] = []
    drift = report.get("drift") if isinstance(report.get("drift"), dict) else None
    if drift is None:
        results += [_result(item, bases, used, rules, None) for item in findings]
    else:
        compared = drift.get("findings") or {}
        states = {ident: _STATES[change]
                  for change in ("added", "updated") for ident in compared.get(change) or ()}
        results += [_result(item, bases, used, rules, states.get(str(item.get("finding_id")), "unchanged"))
                    for item in findings]
        results += [item for removed in compared.get("removed") or ()
                    if (item := _absent(removed, bases, used, rules)) is not None]
    results += [_result(item, bases, used, rules, None) for item in _sorted(report.get("suppressed") or [])]

    original = {base_id: {"uri": _base_uri(label), "description": {"text": bases[label][1]}}
                for label in bases if (base_id := bases[label][0]) in used}
    every = (report.get("summary") or {}).get("findings_by_severity") or {}
    counts = Counter(item.get("severity") for item in findings)
    coverage = report.get("coverage") or {}
    incomplete = bool(coverage.get("incomplete", False))
    return {
        "$schema": SARIF_SCHEMA_URL, "version": SARIF_VERSION,
        "runs": [{
            # Trailing slash gives the category GitHub Code Scanning shows for these results.
            "automationDetails": {"id": "probebox/discover/"},
            "tool": {"driver": {"name": "ProbeBox", "version": __version__, "informationUri": PROBEBOX_REPO_URL,
                                "rules": [rules[rule_id] for rule_id in sorted(rules)]}},
            # The audit ran, and said so itself when a limit left part of the input unexamined: a run
            # that did not finish is a warning about the run, not a tool that failed to execute.
            "invocations": [{
                "executionSuccessful": True,
                **({"startTimeUtc": str(report["generated_at"]).replace("+00:00", "Z")}
                   if report.get("generated_at") else {}),
                **({"toolExecutionNotifications": [{
                    "level": "warning",
                    "message": {"text": "The audit did not finish within its limits. What was left out was not "
                                         "examined, and may have held a finding; see coverage in the properties."},
                    "properties": {"incomplete": True}}]} if incomplete else {}),
            }],
            **({"originalUriBaseIds": original} if original else {}),
            "results": results,
            "properties": {
                "report_type": report.get("report_type"), "scope": report.get("scope"),
                "summary": report.get("summary"),
                "resultsBySeverity": {level: counts.get(level, 0) for level in _ORDER},
                "findingsBySeverity": {level: every.get(level, 0) for level in _ORDER},
                "suppressedFindings": len(report.get("suppressed") or ()),
                "coverage": coverage, "limitations": list(report.get("limitations") or ()),
                **({"drift": drift} if drift is not None else {}),
            },
        }],
    }
