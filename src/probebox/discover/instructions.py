"""Instruction assets an agent loads: Skills, and rule or memory files.

Both are scanned by the same static engine as ``probebox scan-skill``. What differs is where the
findings point: at the asset's location on this machine rather than at a path inside a sample.
An asset that cannot be read safely is reported as not scanned and never guessed at.

An asset is scanned through the directory that was found and verified, which stays open until
the scan is done. The digest of a Skill's manifest and the findings made from it come from the
same bytes. Names that come from the file system are shown under a stand-in unless they are
plain, in what is written about an asset and in the identity of each finding alike: an identity
is a digest, and is computed from the real name.
"""

from __future__ import annotations

import hashlib
from typing import Any

from probebox._safefs import OpenedDir, SafeFsError
from probebox.contracts import make_finding_id
from probebox.discover import sanitize
from probebox.skills.audit import AssetCapability, scan_open_directory, scan_text_with_limits


def relative_path(name: str) -> str:
    """A path inside an asset, with every component shown as a report may show it."""
    return "/".join(sanitize.component(part) for part in name.split("/"))


def summarize(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts and rule names of one asset's findings, with the first location of each rule."""
    by_level: dict[str, int] = {}
    first: dict[str, dict[str, Any]] = {}
    for item in findings:
        by_level[item["evidence_level"]] = by_level.get(item["evidence_level"], 0) + 1
        location = item["location"]
        seen = first.get(item["rule_id"])
        if seen is None or location["start_line"] < seen["start_line"]:
            first[item["rule_id"]] = {"path": location["path"], "start_line": location["start_line"],
                                      "end_line": location["end_line"]}
    return {"counts": by_level, "rules": sorted(first), "first_location": first}


def _record(asset_id: str, kind: str, name: str, source: str, findings: list[dict[str, Any]],
            digest: str | None, coverage: dict[str, Any] | None, extra: dict[str, Any]) -> dict[str, Any]:
    # Findings live in the top-level bounded `findings` list; each asset keeps only compact counts,
    # distinct rule IDs, and first locations so the report stays strictly within the display budget.
    return {"id": asset_id, "kind": kind, "name": name, "source": source, "status": "scanned", "reason": "",
            "sha256": digest, "coverage": coverage, "findings_count": len(findings), **summarize(findings), **extra}


def _shown_coverage(coverage: dict[str, Any]) -> dict[str, Any]:
    """Coverage with the names of the files it talks about shown as a report may show them."""
    shown: dict[str, Any] = {
        "scanned": coverage["scanned"],
        "partial": {relative_path(name): reason for name, reason in coverage["partial"].items()},
        "skipped": {relative_path(name): reason for name, reason in coverage["skipped"].items()},
        "incomplete": bool(coverage.get("incomplete", False)),
    }
    if coverage.get("budget_limits"):
        shown["budget_limits"] = {relative_path(name): reason for name, reason in coverage["budget_limits"].items()}
    return shown


def _anchored(report: dict[str, Any], label: str, asset_id: str) -> list[dict[str, Any]]:
    """The findings of one asset, pointing at where the asset is on this machine."""
    findings: list[dict[str, Any]] = []
    for finding in report["findings"]:
        location = finding["location"]
        original = str(location["path"])
        finding["location"]["path"] = f"{label}/{relative_path(original)}"
        # Inside one asset a path is unique; across a machine it is not, so the identity includes
        # the asset. It is a digest of the real path, which is not written.
        finding["finding_id"] = make_finding_id(
            "skill_static", finding["rule_id"],
            f"{asset_id}:{original}:{location['start_line']}:{location.get('end_line')}")
        finding.setdefault("metadata", {})["asset"] = asset_id
        findings.append(finding)
    return findings


def scan_skill_directory(directory: OpenedDir, name: str, label: str, asset_id: str, capabilities: frozenset[str],
                         extra: dict[str, Any], *,
                         exclude: tuple[int, int] | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Scan one Skill from its directory, which is open and verified and stays so until this
    returns. Returns the asset record and its re-anchored findings."""
    report, digest = scan_open_directory(
        directory, asset_capabilities=frozenset(AssetCapability(item) for item in capabilities), exceed="stop",
        exclude=exclude)
    findings = _anchored(report, label, asset_id)
    record = _record(asset_id, "skill", sanitize.component(name), label, findings, digest,
                     _shown_coverage(report["coverage"]), extra)
    record["asset_capabilities"] = sorted(capabilities)
    return record, findings


def scan_rule_text(name: str, text: str, rules: dict, asset_id: str, label: str,
                   extra: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Scan one rule or memory file as Markdown."""
    found, partial, budget_limits = scan_text_with_limits(name, text, rules, ".md", exceed="stop")
    findings = []
    for finding in found:
        finding.location.path = label
        item = finding.model_dump(exclude_none=True)
        location = item["location"]
        item["finding_id"] = make_finding_id(
            "skill_static", item["rule_id"], f"{asset_id}:{name}:{location['start_line']}:{location.get('end_line')}")
        item["metadata"] = {"asset": asset_id}
        findings.append(item)
    scanned = 1 if text else 0
    coverage: dict[str, Any] = {
        "scanned": scanned,
        "partial": {relative_path(key): value for key, value in partial.items()},
        "skipped": {},
        "incomplete": bool(budget_limits),
    }
    if budget_limits:
        coverage["budget_limits"] = {relative_path(key): value for key, value in budget_limits.items()}
    return _record(asset_id, "rule", sanitize.component(name), label, findings, None, coverage, extra), findings


def unscanned(asset_id: str, kind: str, name: str, label: str, reason: str, extra: dict[str, Any]) -> dict[str, Any]:
    """The record of an asset that was found but could not be scanned."""
    return {"id": asset_id, "kind": kind, "name": name, "source": label, "status": "unscanned", "reason": reason,
            "sha256": None, "coverage": None, "findings_count": 0, "counts": {}, "rules": [], "first_location": {},
            **extra}


def digest_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_failure(error: BaseException) -> str:
    """Why an asset could not be scanned, as a fixed word; the message may hold its content."""
    if isinstance(error, SafeFsError):
        return "unsafe-or-invalid"
    if isinstance(error, ValueError):
        return "unsafe-or-invalid"
    return sanitize.failure_class(error)
