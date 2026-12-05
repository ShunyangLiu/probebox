"""Drift against an earlier discovery report, and suppressions that can be accounted for.

Both files are read offline, within a size limit, and nothing in them is executed. Each is also
where its text enters the report, so it is judged there, once: what a baseline carries into the
new report (ids, rule ids, severities, locations, field names, the time it was generated) has to be
written as a report writes it or the baseline is refused, and what a suppression states for display
(its id and its reason) is kept only as plain text. A path pattern keeps its raw form to match on.

A suppressed finding is never deleted: it moves to the report's ``suppressed`` list with what
suppressed it and the reason that was given, it is left out of what ``--fail-on`` counts, and it
is written to SARIF as an accepted suppression. Drift is what differs between this run and the
baseline: servers, Skills and rule files, hooks and findings that were added, removed or changed.
A finding counts as found whether it is active or suppressed, so suppressing one is not drift.
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, get_args

import yaml

from probebox._safefs import SafeFsError, read_bounded
from probebox.contracts import SeverityLevel
from probebox.discover import sanitize
from probebox.discover.catalog import CWD_LABEL, HOME_LABEL, SYSTEM_LABEL
from probebox.discover.sanitize_values import INLINE_CREDENTIAL

MAX_BASELINE_BYTES = 16 * 1024 * 1024
MAX_SUPPRESS_BYTES = 1024 * 1024
MAX_LISTED = 500  # Ids of one kind and kind of change that the drift section lists.
MAX_REASON = 200
MAX_TEXT = 512  # Characters of an id or a location label the baseline may carry into this report.
_ID_SEPARATORS = re.compile(r"[/:.\[\]#]")  # What separates the names an id is written from.
_ROOT_LABELS = frozenset({HOME_LABEL, CWD_LABEL, SYSTEM_LABEL})
_DRIVE = re.compile(r"[A-Za-z]:\Z")
_FINDING_ID = re.compile(r"[0-9a-f]{32,64}\Z")
# What a report writes in place of a name or an event that is not plain.
_STAND_INS = (re.compile(r"<name-[0-9a-f]{12}>\Z"), re.compile(re.escape(sanitize.REDACTED) + r"\Z"))
# A word of a sentence. A reason is prose: a word with any other character in it, of an address, an
# assignment or a reference, is withheld.
_PROSE = re.compile(r"[\w.,;:!()\[\]'\"’\-–—/]+\Z")
# How a header, a variable or an assignment is written after its name.
_NAMED = r"[\"']?\s*[:=：＝]\s*[\"']?"
# A reference to a variable gives no credential, as the scheme of one is not: neither is withheld here.
_NO_REFERENCE = r"(?!\$|\{\{|<|%|env\.|[^\s\"']+\s+(?:\$|\{\{|<|%|env\.))"
# An authorization as it is written whole: after ``Authorization``, under whatever name, a scheme and the
# credentials after it, in two words; after another credential-named word, a scheme and what follows it.
_AUTHORIZATION = re.compile(
    rf"\b(?:[a-z0-9]+[_-])*(?:authorization[a-z0-9_-]*{_NAMED}{_NO_REFERENCE}(?:[^\s\"']+\s+)?"
    rf"|(?:api[-_]?key|token|secret|passw(?:or)?d|credential)[a-z0-9_-]*{_NAMED}"
    rf"(?:bearer|basic|token|digest)\s+{_NO_REFERENCE})[^\s\"']+", re.I)
_WILDCARDS = re.compile(r"([*?\[\]])")
_LEVELS = get_args(SeverityLevel)
# What a server's description holds that one run to the next may differ in without the server changing.
_VOLATILE = frozenset({"probe_token", "probe_transports", "probed", "tools", "shared_clients"})


class BaselineError(ValueError):
    """A baseline or suppression file could not be read, or does not say what it should."""


@dataclass(frozen=True)
class SuppressionRule:
    """One suppression: every finding of a rule, one finding, or a rule narrowed to a client or a path.

    A client narrows the findings that state one, as configuration, hook and cross-asset findings do;
    a finding of a Skill's own text states none, and is narrowed by its path instead.
    """

    origin: str  # "ignore-rule" (the command line) or "suppress-file".
    reason: str
    rule_id: str | None = None
    finding_id: str | None = None
    client: str | None = None
    path: str | None = None
    expires: date | None = None
    ident: str = ""  # What the entry of a suppress file calls itself, when it does.

    def matches(self, finding: dict[str, Any], today: date) -> bool:
        """Whether this rule suppresses ``finding`` today. An expired rule suppresses nothing."""
        if self.expires is not None and today > self.expires:
            return False
        if self.finding_id is not None and finding.get("finding_id") != self.finding_id:
            return False
        if self.rule_id is not None and finding.get("rule_id") != self.rule_id:
            return False
        if self.client is not None and (finding.get("metadata") or {}).get("client") != self.client:
            return False
        if self.path is not None:
            location = str((finding.get("location") or {}).get("path") or "")
            if location != self.path and not fnmatch.fnmatchcase(location, self.path):
                return False
        return self.finding_id is not None or self.rule_id is not None

    def audit_record(self) -> dict[str, Any]:
        """What the report says about a suppression: what matched, why, and until when. The rule, the
        finding and the client are shown as they matched; a path pattern matched as written, and is
        shown as a report shows a path."""
        record: dict[str, Any] = {"origin": self.origin, "reason": self.reason}
        for key, name in (("ident", "id"), ("rule_id", "rule_id"), ("finding_id", "finding_id"), ("client", "client"),
                          ("path", "path")):
            if (value := getattr(self, key)) not in (None, ""):
                record[name] = _shown_path(value) if key == "path" else value
        if self.expires is not None:
            record["expires"] = self.expires.isoformat()
        return record


def _shown_path(pattern: str) -> str:
    """A path pattern as the report shows it: the names that stand in it as a report shows a path
    component, its root label and its wildcards as themselves. The pattern itself is what matches on."""
    def shown(part: str) -> str:
        return "".join(piece if piece in ("", "*", "?", "[", "]") else sanitize.component(piece)
                       for piece in _WILDCARDS.split(part))

    root, _, below = pattern.replace("\\", "/").partition("/")
    kept = root in _ROOT_LABELS or _DRIVE.fullmatch(root)  # A root's label, as a report writes it.
    return "/".join([root if kept or not root else shown(root), *map(shown, below.split("/"))])


def _reason(raw: Any, where: str) -> str:
    """A reason as one line of plain text: it is written into every export of the report. A reason is
    prose, so a word is kept when it is written like a word; one shaped like a credential, with a
    character of an address or an assignment in it, or written as the value of a credential-named
    word or header, is withheld. An authorization is withheld whole first, its scheme with its
    credentials: read as an assignment of one word, it left the credential after ``Bearer`` behind."""
    if not isinstance(raw, str) or not raw.strip():
        raise BaselineError(f"{where} must state a reason")
    text = "".join(char if char.isprintable() else " " for char in raw)
    text = INLINE_CREDENTIAL.sub(sanitize.REDACTED, _AUTHORIZATION.sub(sanitize.REDACTED, text))
    return " ".join(sanitize.REDACTED if sanitize.secret_like(word) or not _PROSE.fullmatch(word) else word
                    for word in text.split())[:MAX_REASON].rstrip()


def _shown_name(piece: str) -> bool:
    """Whether ``piece`` is a name as a report shows one: itself when it is plain, as
    ``sanitize.component`` judges a name, or the stand-in a report writes in its place."""
    return any(stand_in.fullmatch(piece) for stand_in in _STAND_INS) or sanitize.component(piece) == piece


def _named(value: Any) -> bool:
    """Whether ``value`` is written only from names as a report shows them, joined by what joins
    them in an id or a rule id."""
    return (isinstance(value, str) and 0 < len(value) <= MAX_TEXT and value == value.strip()
            and all(_shown_name(piece) for piece in _ID_SEPARATORS.split(value) if piece))


def _label(value: Any) -> bool:
    """Whether ``value`` is a location label as a report writes it: a root's label, or the path of a
    root the operator named, over names as a report shows them."""
    if not isinstance(value, str) or not 0 < len(value) <= MAX_TEXT:
        return False
    root, _, below = value.replace("\\", "/").partition("/")
    if root and root not in _ROOT_LABELS and not _DRIVE.fullmatch(root):
        below = value.replace("\\", "/")  # A root the operator named: each part of it is a name like any other.
    return all(_shown_name(piece) for piece in below.split("/") if piece)


def _shaped(document: dict[str, Any], name: str) -> None:
    """Refuse a baseline from which this run would repeat anything not written as a report writes it:
    the ids of what it lists and the names of their fields, the id, rule, severity and location of the
    findings it holds, active or suppressed, and the time it was generated."""
    def unshaped(where: str) -> BaselineError:
        return BaselineError(f"--baseline is not shaped like a ProbeBox discovery report ({where}): {name}")

    if document.get("generated_at") is not None:
        try:
            datetime.fromisoformat(document["generated_at"])
        except (TypeError, ValueError):
            raise unshaped("generated_at") from None
    for key, kind in (("hooks", list), ("suppressed", list), ("coverage", dict)):
        if document.get(key) is not None and not isinstance(document[key], kind):
            raise unshaped(key)
    for key in ("mcp_servers", "instruction_assets", "hooks"):
        for index, item in enumerate(document.get(key) or []):
            if not isinstance(item, dict) or not _named(item.get("id")) or not all(
                    sanitize.variable_name(field) == field for field in item):
                raise unshaped(f"{key}[{index}]")
    for key in ("findings", "suppressed"):
        for index, item in enumerate(document.get(key) or []):
            location = (item.get("location") if isinstance(item, dict) else None) or {}
            if (not isinstance(item, dict) or not _FINDING_ID.fullmatch(str(item.get("finding_id") or ""))
                    or not _named(item.get("rule_id")) or item.get("severity") not in (None, *_LEVELS)
                    or not isinstance(location, dict)
                    or location.get("path") is not None and not _label(location["path"])):
                raise unshaped(f"{key}[{index}]")


def _read(path: Path, limit: int, option: str) -> str:
    try:
        data = read_bounded(path, limit, check_parents=False)
    except SafeFsError as error:
        if error.reason == "limit":
            raise BaselineError(f"{option} is larger than {limit // (1024 * 1024)} MiB: {path.name}") from None
        raise BaselineError(f"{option} cannot be opened safely ({error.reason}): {path.name}") from None
    except OSError as error:
        raise BaselineError(f"{option} cannot be read ({sanitize.failure_class(error)}): {path.name}") from None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise BaselineError(f"{option} is not UTF-8: {path.name}") from None


def load_baseline(path: Path) -> dict[str, Any]:
    """An earlier ``discover_audit`` report, as written by ``--output``. One that is not shaped like a
    report ProbeBox wrote is refused rather than read: nothing of it is repeated into a new report."""
    text = _read(path, MAX_BASELINE_BYTES, "--baseline")  # Its own refusals are not a JSON problem.
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        raise BaselineError(f"--baseline is not valid JSON: {path.name}") from None
    if not isinstance(document, dict) or document.get("report_type") != "discover_audit" or not all(
            isinstance(document.get(key), list) for key in ("mcp_servers", "instruction_assets", "findings")):
        raise BaselineError(f"--baseline is not a ProbeBox discovery report: {path.name}")
    _shaped(document, path.name)
    return document


def _day(value: Any, where: str) -> date | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        value = value.date()
    elif isinstance(value, str):
        try:
            value = date.fromisoformat(value.strip())
        except ValueError:
            raise BaselineError(f"{where} has an expires date that is not YYYY-MM-DD") from None
    if not isinstance(value, date):
        raise BaselineError(f"{where} has an expires date that is not a date")
    return value


def _entry(item: Any, index: int) -> SuppressionRule:
    """One entry of a suppress file: what it suppresses, why, and until when. The reason is required,
    since a suppression nobody can account for is only a finding deleted."""
    where = f"--suppress-file entry {index + 1}"
    if not isinstance(item, dict):
        raise BaselineError(f"{where} is not a mapping")
    fields: dict[str, str | None] = {}
    for key in ("id", "rule_id", "finding_id", "client", "path"):
        value = item.get(key)
        if value is not None and not isinstance(value, str):
            raise BaselineError(f"{where}: {key} must be a string")
        fields[key] = value.strip() or None if isinstance(value, str) else None
    # The id is written next to every finding it suppresses, so it is a plain name or the file is refused.
    if fields["id"] and sanitize.variable_name(fields["id"]) != fields["id"]:
        raise BaselineError(f"{where}: id must be a plain name of letters, digits, '.', '-' or '_'")
    if not (fields["rule_id"] or fields["finding_id"]):
        raise BaselineError(f"{where} names neither a rule_id nor a finding_id")
    return SuppressionRule("suppress-file", _reason(item.get("reason"), where), fields["rule_id"],
                           fields["finding_id"], fields["client"], fields["path"], _day(item.get("expires"), where),
                           fields["id"] or "")


def load_suppressions(ignore_rules: Iterable[str] = (), suppress_file: Path | None = None
                        ) -> list[SuppressionRule]:
    """The suppressions of one run: every ``--ignore-rule``, then every entry of the suppress file."""
    rules = [SuppressionRule("ignore-rule", f"Ignored with --ignore-rule {rule.strip()}", rule_id=rule.strip())
             for rule in ignore_rules if rule.strip()]
    if suppress_file is None:
        return rules
    text = _read(suppress_file, MAX_SUPPRESS_BYTES, "--suppress-file")
    try:
        document = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError):  # A date the reader cannot build is a ValueError of its own.
        raise BaselineError(f"--suppress-file is not YAML or JSON: {suppress_file.name}") from None
    if isinstance(document, dict) and isinstance(document.get("suppressions"), list):
        document = document["suppressions"]
    if not isinstance(document, list):
        raise BaselineError("--suppress-file must be a list, or a mapping with a 'suppressions' list")
    return rules + [_entry(item, index) for index, item in enumerate(document)]


def match_suppression(finding: dict[str, Any], rules: list[SuppressionRule], *, today: date) -> SuppressionRule | None:
    """The first of ``rules`` that suppresses ``finding`` today, if any."""
    return next((rule for rule in rules if rule.matches(finding, today)), None)


def _server(server: dict[str, Any]) -> dict[str, Any]:
    stable = {key: value for key, value in server.items() if key not in _VOLATILE and key != "id"}
    if isinstance(stable.get("url"), dict):
        stable["url"] = {key: value for key, value in stable["url"].items() if key != "resolved"}
    return stable


def _asset(asset: dict[str, Any]) -> dict[str, Any]:
    return {key: asset.get(key) for key in ("kind", "source", "status", "reason", "sha256", "rules", "placements")}


def _indexed(items: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    return {str(item[key]): item for item in items if isinstance(item, dict) and isinstance(item.get(key), str)}


def _diff(before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]], fingerprint) -> dict[str, Any]:
    """What was added, removed and changed, by id. A changed entry names the fields that differ."""
    added = sorted(after.keys() - before.keys())
    removed = sorted(before.keys() - after.keys())
    changed: list[dict[str, Any]] = []
    for ident in sorted(before.keys() & after.keys()):
        old, new = fingerprint(before[ident]), fingerprint(after[ident])
        if old != new:
            changed.append({"id": ident, "fields": sorted(key for key in old.keys() | new.keys()
                                                          if old.get(key) != new.get(key))})
    return _bounded(added=added, removed=removed, changed=changed)


def _bounded(**groups: list[Any]) -> dict[str, Any]:
    """Each group of changes, with at most ``MAX_LISTED`` listed and the rest counted."""
    out: dict[str, Any] = {}
    for name, items in groups.items():
        out[name] = items[:MAX_LISTED]
        if len(items) > MAX_LISTED:
            out[f"{name}_omitted"] = len(items) - MAX_LISTED
    return out


def _findings(before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Findings by identity: added, removed (kept with what they were, for SARIF's ``absent``
    results) and updated (same identity, another severity or summary)."""
    added = sorted(after.keys() - before.keys())
    removed = [{"finding_id": ident, "rule_id": item.get("rule_id"), "severity": item.get("severity"),
                "path": (item.get("location") or {}).get("path")}
               for ident, item in sorted(before.items()) if ident not in after]
    common = before.keys() & after.keys()
    updated = sorted(ident for ident in common
                     if (before[ident].get("severity"), before[ident].get("summary"))
                     != (after[ident].get("severity"), after[ident].get("summary")))
    return {**_bounded(added=added, removed=removed, updated=updated), "unchanged": len(common) - len(updated)}


def _hook(hook: dict[str, Any]) -> dict[str, Any]:
    """A hook by everything but its id, its fingerprint of the definition as written included: a
    command that changed where the sanitized view shows nothing of it still differs."""
    return {key: value for key, value in hook.items() if key != "id"}


def _produced(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Every finding a report produced, active or suppressed: a suppression is accounted for apart
    from drift, so a finding that was suppressed since the baseline was still found."""
    return [*(report.get("findings") or []), *(report.get("suppressed") or [])]


def compute_drift(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """What differs between this run and ``baseline``: nothing is fetched or opened to find out.

    Findings are compared as the reports hold them, suppressed ones among them. When either report
    omitted some for their number, ``findings_truncated`` says so, since the comparison then cannot
    be whole.
    """
    sections = {
        "servers": _diff(_indexed(baseline.get("mcp_servers") or [], "id"),
                         _indexed(current.get("mcp_servers") or [], "id"), _server),
        "assets": _diff(_indexed(baseline.get("instruction_assets") or [], "id"),
                        _indexed(current.get("instruction_assets") or [], "id"), _asset),
        "hooks": _diff(_indexed(baseline.get("hooks") or [], "id"), _indexed(current.get("hooks") or [], "id"), _hook),
        "findings": _findings(_indexed(_produced(baseline), "finding_id"),
                              _indexed(_produced(current), "finding_id")),
    }
    total = sum(len(items) + section.get(f"{name}_omitted", 0)
                for section in sections.values() for name, items in section.items() if isinstance(items, list))
    truncated = any((report.get("coverage") or {}).get("findings_omitted") for report in (current, baseline))
    return {"baseline_generated_at": baseline.get("generated_at"), "total_changes": total, "has_drift": total > 0,
            "findings_truncated": bool(truncated), **sections}


def today() -> date:
    """The day a suppression's expiry is judged on."""
    return datetime.now(UTC).date()
