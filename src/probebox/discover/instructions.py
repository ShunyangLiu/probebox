"""Instruction assets an agent loads: Skills, and rule or memory files.

Both are scanned by the same static engine as ``probebox scan-skill``. What differs is where the
findings point: at the asset's location on this machine rather than at a path inside a sample.
An asset that cannot be read safely is reported as not scanned and never guessed at.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from probebox._safefs import SafeFsError, open_path
from probebox.contracts import make_finding_id
from probebox.discover import sanitize
from probebox.skills.audit import AssetCapability, scan_skill, scan_text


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
    return {"id": asset_id, "kind": kind, "name": name, "source": source, "status": "scanned", "reason": "",
            "sha256": digest, "coverage": coverage, **summarize(findings), "findings": findings, **extra}


def scan_skill_directory(path: Path, label: str, asset_id: str, capabilities: frozenset[str],
                         extra: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Scan one Skill directory. Returns the asset record and its re-anchored findings."""
    report = scan_skill(path, asset_capabilities=frozenset(AssetCapability(item) for item in capabilities))
    with open_path(path, file_maximum=0, file_kind_error="not a directory", file_size_error="not a directory") as opened:
        digest = hashlib.sha256(opened.read_file("SKILL.md", maximum=sanitize.MAX_TEXT_BYTES)).hexdigest()
    findings = []
    for finding in report["findings"]:
        location = finding["location"]
        relative = str(location["path"])
        finding["location"]["path"] = f"{label}/{relative}"
        # Inside one Skill a path is unique; across a machine it is not, so the identity includes the asset.
        finding["finding_id"] = make_finding_id(
            "skill_static", finding["rule_id"],
            f"{asset_id}:{relative}:{location['start_line']}:{location.get('end_line')}")
        finding.setdefault("metadata", {})["asset"] = asset_id
        findings.append(finding)
    record = _record(asset_id, "skill", path.name, label, findings, digest, report["coverage"], extra)
    record["asset_capabilities"] = sorted(capabilities)
    return record, findings


def scan_rule_text(name: str, text: str, rules: dict, asset_id: str, label: str,
                   extra: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Scan one rule or memory file as Markdown."""
    found, partial = scan_text(name, text, rules, ".md")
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
    coverage = {"scanned": scanned, "partial": dict(partial), "skipped": {}}
    return _record(asset_id, "rule", name, label, findings, None, coverage, extra), findings


def unscanned(asset_id: str, kind: str, name: str, label: str, reason: str, extra: dict[str, Any]) -> dict[str, Any]:
    """The record of an asset that was found but could not be scanned."""
    return {"id": asset_id, "kind": kind, "name": name, "source": label, "status": "unscanned", "reason": reason,
            "sha256": None, "coverage": None, "counts": {}, "rules": [], "first_location": {}, "findings": [],
            **extra}


def digest_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_failure(error: BaseException) -> str:
    if isinstance(error, SafeFsError | ValueError):
        return "unsafe-or-invalid"
    return sanitize.failure_class(error)
