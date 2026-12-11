"""Auditing a directory of Skills: which of its immediate children are Skills, and one report over all.

A Skill is a directory that holds a ``SKILL.md``. The given directory's own ``SKILL.md`` makes it
one Skill, as before; without one, its immediate subdirectories are taken, one Skill each. A link
is never followed out of that tree, and nothing deeper is reached, so what is audited is what the
given directory holds.
"""

from __future__ import annotations

import zipfile
import zlib
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from probebox._safefs import plain_stat
from probebox.contracts import REPORT_SCHEMA_VERSION
from probebox.discover.sanitize_values import component
from probebox.gate import counts_of
from probebox.skills.audit import scan_skill

MANIFEST = "SKILL.md"
SCAN_ERRORS = (ValueError, OSError, EOFError, NotImplementedError, zipfile.BadZipFile, zlib.error)


def skill_directories(root: Path) -> list[Path]:
    """The immediate subdirectories of ``root`` that hold a ``SKILL.md``, in name order.

    A candidate is only taken when it is a plain directory inside the batch: its own resolved path
    must stay under the resolved root, so the batch reads nothing the root does not hold.
    """
    resolved = root.resolve()
    return [child for child in sorted(resolved.iterdir(), key=lambda item: item.name.casefold())
            if not child.is_symlink() and child.is_dir()
            and child.resolve().is_relative_to(resolved)
            and (child / MANIFEST).is_file()]


def directories_of(path: Path) -> list[Path] | None:
    """The Skills a batch directory holds, or None when ``path`` is one Skill or an archive.

    A directory without a ``SKILL.md`` of its own and without a Skill directly below it is a
    mistake rather than an empty batch, and is refused with what to pass instead. The root is
    checked as the single-Skill reader checks its input, so a link is refused here too.
    """
    if not path.is_dir() or (path / MANIFEST).is_file():
        return None
    plain_stat(path, check_parents=False)
    found = skill_directories(path)
    if not found:
        raise ValueError(f"no Skill directory with {MANIFEST} under this directory; pass the Skill itself")
    return found


def parse_rules(values: Iterable[str]) -> frozenset[str]:
    """``--ignore-rule`` values, repeatable and comma-separated, as one set of rule ids."""
    return frozenset(part.strip() for value in values for part in value.split(",") if part.strip())


def without_rules(findings: list[dict[str, Any]], rules: frozenset[str]) -> tuple[list[dict[str, Any]], int]:
    """The findings of rules that were not ignored, and how many were dropped."""
    if not rules:
        return list(findings), 0
    kept = [item for item in findings if item.get("rule_id") not in rules]
    return kept, len(findings) - len(kept)


def scan_batch(directories: list[Path], *, ignore: frozenset[str] = frozenset()) -> dict[str, Any]:
    """One report over every Skill directory: each Skill's findings, and the totals and status.

    A Skill that cannot be audited is kept in the report with the reason, so the batch still
    prints what the others held; the caller treats that as the run not being established.

    A directory's name is the report's name for it only once the discovery sanitizer has read it:
    a name shaped like a credential becomes a stable placeholder, while the audit itself still
    reads the real directory.
    """
    skills: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for directory in directories:
        name = component(directory.name)
        try:
            report = scan_skill(directory)
        except SCAN_ERRORS as error:
            errors.append({"name": name,
                           "reason": str(error) if type(error) is ValueError else type(error).__name__})
            continue
        findings, ignored = without_rules(list(report.get("findings") or []), ignore)
        skills.append({"name": name, "coverage": report.get("coverage") or {},
                       "findings": findings, "findings_ignored": ignored})
    findings = [item for skill in skills for item in skill["findings"]]
    return {
        "report_type": "skill_batch_audit",
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "skills": skills,
        "summary": {
            "skills": len(skills),
            "errors": errors,
            "findings": len(findings),
            "findings_by_severity": counts_of(findings),
            "findings_ignored": sum(skill["findings_ignored"] for skill in skills),
            "incomplete": any(skill["coverage"].get("incomplete") for skill in skills),
        },
    }
