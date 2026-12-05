"""A discovery report as a SARIF 2.1.0 log.

Every value in a report is already sanitized, and this view escapes it again on the way out, as
the other views do. A result's location is a URI relative to the search root it is under, named
by ``uriBaseId``; the run declares each base it uses in ``originalUriBaseIds``, so no URI carries
a ``$HOME/...`` label as if it were a path. A directory the operator named is a real file URI,
whoever's report it is: its path is read in the form it is written, as a Windows path or as a
POSIX one. A root whose absolute path the report keeps to itself, the user's home directory and
the system directories, is declared by its description alone, as SARIF allows for exactly this
purpose. A file below the working directory that was scanned is named by its path below it with
no base at all, which is what a code scanner resolves against the root of the repository it analyses.

With a baseline, every result says how it stands against it (``baselineState``): a suppressed
finding was still found in this run, so it has its state and its ``suppressions`` together, and a
finding that has disappeared since is reported once, as ``absent``.
"""

from __future__ import annotations

from collections import Counter
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import quote

from probebox.discover import cross_asset, hooks, servers
from probebox.discover.sources import shown_root
from probebox.sarif import (
    PROBEBOX_REPO_URL,
    sarif_level,
    sarif_log,
    security_score,
    tool_component,
)
from probebox.standards import OWASP_ASI_URL

# The levels from the most to the least severe: the order the views list findings in, and count them by.
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SAFE = "/-._~"
# A base: the id a location names it by, what to call it, and the path the operator gave it where they
# gave one. A root the report shows by a label was given none, and states no URI.
_Base = tuple[str, str, str]
# The label of a root as a report shows it, and its base. The working directory has no base of its own:
# its files are named by their path below it.
_ROOTS = {"$HOME": ("HOME", "the user's home directory", ""),
          "$CWD": ("", "the working directory that was scanned", ""),
          "$SYSTEM": ("SYSTEM", "the system-managed directories", "")}
# How the report names a change of a finding against the baseline, and how SARIF names the same state.
_STATES = {"added": "new", "updated": "updated"}


def report_text(value: Any) -> str:
    """Any value of a report as plain text, for a view that shows it as one: nothing as "", a list or
    a mapping as its items joined by commas, and anything else as ``str`` writes it."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(report_text(item) for item in value)
    if isinstance(value, dict):
        return ", ".join(f"{key}: {report_text(item)}" for key, item in sorted(value.items()))
    return str(value)


def sorted_by_severity(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings as every view lists them: the most severe first, and by rule among equals."""
    return sorted(items, key=lambda item: (
        SEVERITY_ORDER.get(item.get("severity"), 9), str(item.get("rule_id"))))


def _bases(report: dict[str, Any]) -> dict[str, _Base]:
    """Every root of the report as a base, by the label a finding under it carries: the label of a
    root the report shows by one, and the path of a directory the operator named as a report shows
    a path. The anchor of a path is kept, ``/`` and ``C:/`` among them, since a finding may be
    anywhere below the root of a file system."""
    bases: dict[str, _Base] = {}
    extra = 0
    for root in (report.get("scope") or {}).get("roots") or []:
        written, given = str(root), str(root).replace("\\", "/")
        known = next((prefix for prefix in _ROOTS if given == prefix or given.startswith(prefix + "/")), None)
        if known is not None:
            bases[known] = _ROOTS[known]  # One base for the system directories, whatever their number.
        else:
            extra += 1
            bases[shown_root(written).replace("\\", "/")] = (f"ROOT_{extra}", "a directory given with --root", given)
    return bases


def _base(base: _Base) -> dict[str, Any]:
    """The entry of one base in ``originalUriBaseIds``. A root the report shows by a label declares
    what it is and states no URI, which SARIF allows so that an absolute path need not be revealed;
    anything else is a directory the operator named, and is the URI of that directory."""
    _, description, given = base
    return {"description": {"text": description}, **({"uri": _directory_uri(given)} if given else {})}


def _directory_uri(given: str) -> str:
    """The URI of a directory the operator named. It ends with one slash, for the root of a file
    system too. The path is read in the form the report writes it, on whichever machine the report
    is converted: ``C:/...`` is a Windows path, and its drive letter is written as it is, as a code
    scanner reads it; ``//server/share/...`` is one too, and the server of the share is the
    authority of the URI; anything else is a POSIX path. Each is what the standard library writes
    for a path of that form, put together here since ``PurePath.as_uri`` is deprecated from 3.14."""
    windows = PureWindowsPath(given)
    if windows.drive.endswith(":"):
        return f"file:///{windows.drive}{quote(windows.as_posix()[2:], safe='/').rstrip('/')}/"
    return ("file:" if windows.drive else "file://") + quote(
        (windows if windows.drive else PurePosixPath(given)).as_posix(), safe="/").rstrip("/") + "/"


def _artifact(label: str, bases: dict[str, _Base], used: set[str]) -> dict[str, str]:
    """Where a finding points: its path below the root it is under. The longest matching root wins,
    so a directory given with ``--root`` inside another root is named before the larger one. Under
    the working directory that was scanned the path names the file in the repository and needs no
    base; under any other root it is relative to that root's base."""
    label = label.replace("\\", "/")
    for prefix in sorted(bases, key=len, reverse=True):
        base_id = bases[prefix][0]
        if label == prefix or label.startswith(prefix if prefix.endswith("/") else prefix + "/"):
            location = {"uri": quote(label[len(prefix):].lstrip("/"), safe=_SAFE) or "."}
            if base_id:
                used.add(base_id)
                location["uriBaseId"] = base_id
            return location
    return {"uri": quote(label, safe=_SAFE)}  # A label that is under no root.


def _rule(rule_id: str, item: dict[str, Any]) -> dict[str, Any]:
    """What a rule says about itself, the same for every result of it: its title, what it means,
    and the level and security-severity of its most severe result."""
    fixed = {**servers.RULES, **hooks.RULES, **cross_asset.RULES}.get(rule_id)
    title, description, severity = fixed or (str(item.get("title") or rule_id), "", item.get("severity"))
    codes = [str(code).upper() for code in item.get("owasp_asi") or ()]
    return {
        "id": rule_id, "name": rule_id, "shortDescription": {"text": title},
        "helpUri": OWASP_ASI_URL if codes else PROBEBOX_REPO_URL,
        "defaultConfiguration": {"level": sarif_level(severity)},
        "properties": {"tags": ["security", "ai-agent", *(f"external/owasp-asi/{code}" for code in codes), *codes],
                       "security-severity": security_score(severity)},
        **({"help": {"text": description}} if description else {}),
    }


def _location(item: dict[str, Any], bases: dict[str, _Base], used: set[str]) -> dict[str, Any]:
    where = item.get("location") or {}
    physical: dict[str, Any] = {"artifactLocation": _artifact(str(where.get("path") or ""), bases, used)}
    if where.get("kind") == "file" and where.get("start_line"):
        physical["region"] = {"startLine": where["start_line"], "endLine": where.get("end_line")}
    else:
        # A configuration file: the position within it is by index, not by line.
        return {"physicalLocation": physical, "logicalLocations": [
            {"fullyQualifiedName": report_text((item.get("metadata") or {}).get("pointer")) or "file", "kind": "resource"}]}
    return {"physicalLocation": physical}


def _result(item: dict[str, Any], bases: dict[str, _Base], used: set[str], rules: dict[str, dict[str, Any]],
            state: str | None) -> dict[str, Any]:
    rule_id = str(item.get("rule_id"))
    if rule_id not in rules:
        rules[rule_id] = _rule(rule_id, item)
    metadata = item.get("metadata") or {}
    result: dict[str, Any] = {
        "ruleId": rule_id, "level": sarif_level(item.get("severity")),
        "message": {"text": report_text(item.get("summary"))},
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
                                    "justification": report_text(suppression.get("reason")) or "Suppressed"}
        if suppression.get("id"):
            accepted["properties"] = {"id": str(suppression["id"])}
        result["suppressions"] = [accepted]
    return result


def _absent(removed: dict[str, Any], bases: dict[str, _Base], used: set[str],
            rules: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """A finding the baseline held and this run did not produce, so that a consumer of the log can
    tell it from one that was never there."""
    item = {"rule_id": removed["rule_id"], "severity": removed.get("severity"), "finding_id": removed["finding_id"],
            "location": {"kind": "config", "path": removed.get("path")}, "metadata": {}}
    return {**_result(item, bases, used, rules, "absent"), "level": "none",
            "message": {"text": "In the baseline, and not found in this run."}}


def discover_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """A discovery report as a SARIF 2.1.0 log: one result per finding this run produced, a
    suppressed one included, and one per finding the baseline held and this run did not. The run's
    properties say how many findings were produced in all, which a gate goes by."""
    bases = _bases(report)
    used: set[str] = set()
    rules: dict[str, dict[str, Any]] = {}
    findings = sorted_by_severity(report.get("findings") or [])
    produced = findings + sorted_by_severity(report.get("suppressed") or [])
    drift = report.get("drift") if isinstance(report.get("drift"), dict) else None
    compared = (drift or {}).get("findings") or {}
    # With a baseline, every result carries its state, a suppressed finding's among them: SARIF has
    # the state on all results of a run or on none, and the drift already counts a suppressed finding
    # as found in this run, so it is not reported absent as well.
    states = {ident: _STATES[change] for change in ("added", "updated") for ident in compared.get(change) or ()}
    results = [_result(item, bases, used, rules,
                       states.get(str(item.get("finding_id")), "unchanged") if drift is not None else None)
               for item in produced]
    results += [_absent(removed, bases, used, rules) for removed in compared.get("removed") or ()]

    original = {base[0]: _base(base) for base in bases.values() if base[0] in used}
    every = (report.get("summary") or {}).get("findings_by_severity") or {}
    counts = Counter(item.get("severity") for item in findings)
    coverage = report.get("coverage") or {}
    incomplete = bool(coverage.get("incomplete", False))
    return sarif_log([{
        # Trailing slash gives the category GitHub Code Scanning shows for these results.
        "automationDetails": {"id": "probebox/discover/"},
        "tool": tool_component([rules[rule_id] for rule_id in sorted(rules)]),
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
            "resultsBySeverity": {level: counts.get(level, 0) for level in SEVERITY_ORDER},
            "findingsBySeverity": {level: every.get(level, 0) for level in SEVERITY_ORDER},
            "suppressedFindings": len(report.get("suppressed") or ()),
            "coverage": coverage, "limitations": list(report.get("limitations") or ()),
            **({"drift": drift} if drift is not None else {}),
        },
    }])
