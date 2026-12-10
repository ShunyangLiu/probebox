"""The project scripts a hook names: read as bounded text and passed through the static audit.

A hook's command is never run, here or anywhere else in discovery. What it names by a
project-relative path is opened the way any discovered file is: never through a link, never
outside the root that was opened, never a ``.env`` file, and at most 128 KiB. Its text is then
scanned by the same rules that judge a Skill, and the rules that fired are named by the finding.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING

from probebox._safefs import SafeFsError, read_bounded
from probebox.contracts import Finding, FindingLocation, make_finding_id
from probebox.discover import sanitize
from probebox.discover.catalog import PROJECT
from probebox.discover.sources import Root, file_reason
from probebox.skills.audit import load_rules, scan_text_with_limits
from probebox.skills.inputs import MAX_FILE
from probebox.skills.text_types import CODE_TYPES

if TYPE_CHECKING:
    from probebox.discover.audit import _State

RULE = "discover/hook-script"
RULE_INFO = ("Hook runs a project script the static audit flags",
             "A command of the hook names a script in the project; the text of that script raises the rules "
             "listed, and the hook would run it.", "medium")
_LEVELS = ("low", "medium", "high", "critical")
_SCRIPTS = CODE_TYPES - {".yaml", ".yml", ".json"}
_PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.\w+\Z")
_UNREADABLE = frozenset({".git", ".hg", ".svn", "__pycache__", ".venv", "node_modules"})


def references(words: Iterable[str]) -> list[str]:
    """The words of a hook command that name a script by a path inside the project."""
    return [token for word in words
            if (token := word.removeprefix("./")) and _PATH.fullmatch(token)
            and Path(token).suffix.lower() in _SCRIPTS]


def _target(root: Root, token: str) -> Path | None:
    """The file a token names below the root, resolved; none when it leads out of the root or is withheld."""
    parts = token.split("/")
    if any(part in _UNREADABLE or part.startswith(".env") for part in parts):
        return None
    base = Path(root.path).resolve()
    try:
        resolved = (base / token).resolve()
    except OSError:
        return None
    return resolved if resolved.is_relative_to(base) and resolved.is_file() else None


def _finding(client: str, scope: str, root_label: str, source: str, token: str, severity: str,
             rules_hit: list[str], line: int) -> Finding:
    return Finding(
        finding_id=make_finding_id("discover_config", RULE, f"{source}:script:{token}"),
        rule_id=RULE, source="discover_config", evidence_level="clue", severity=severity,
        title=RULE_INFO[0], summary=f"Hook '{source}' runs '{token}', whose text raises {', '.join(rules_hit)}.",
        owasp_asi=["ASI05"], channel="static", location=FindingLocation(kind="config", path=source),
        evidence=[f"script={token}", f"line={line}", f"rules={','.join(rules_hit)}"],
        metadata={"client": client, "scope": scope, "root": root_label, "pointer": f"script:{token}"},
    )


def scan(state: _State, root: Root, *, client: str, scope: str, source: str, words: Iterable[str]) -> list[Finding]:
    """One finding per referenced script whose text the static rules flag with anything at all."""
    if root.scope != PROJECT:
        return []  # A project script is only known to be in the project when the root is the project.
    rules = load_rules()
    findings: list[Finding] = []
    for token in sorted(set(references(words))):
        target = _target(root, token)
        if target is None:
            continue
        try:
            data = read_bounded(target, MAX_FILE, check_parents=False)
        except (SafeFsError, OSError) as error:
            reason = file_reason(error) if isinstance(error, SafeFsError) else sanitize.failure_class(error)
            state.incomplete = state.incomplete or reason == "too-large"
            state.not_scanned.append({"source": sanitize.label_path(root.label, *token.split("/")),
                                      "pointer": "", "reason": reason})
            continue
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue
        found, _partial, _limits = scan_text_with_limits(token, text, rules, target.suffix.lower(), exceed="stop")
        if not found:
            continue
        severity = max((item.severity for item in found), key=_LEVELS.index)
        first = min(found, key=lambda item: (item.location.start_line, item.rule_id))
        findings.append(_finding(client, scope, root.label, source, token, severity,
                                 sorted({item.rule_id for item in found}), first.location.start_line))
    return findings
