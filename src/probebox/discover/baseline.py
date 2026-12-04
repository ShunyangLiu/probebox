"""Drift against an earlier discovery report, and suppressions that can be accounted for.

Both files are read offline, within a size limit, and nothing in them is executed. A suppressed
finding is never deleted: it moves to the report's ``suppressed`` list with what suppressed it
and the reason that was given, it is left out of what ``--fail-on`` counts, and it is written to
SARIF as an accepted suppression. Drift is what differs between this run and the baseline:
servers, Skills and rule files, hooks and findings that were added, removed or changed.
"""

from __future__ import annotations

import fnmatch
import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml

from probebox._safefs import SafeFsError, read_bounded
from probebox.discover import sanitize

MAX_BASELINE_BYTES = 16 * 1024 * 1024
MAX_SUPPRESS_BYTES = 1024 * 1024
MAX_LISTED = 500  # Ids of one kind and kind of change that the drift section lists.
MAX_REASON = 200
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
        """What the report says about a suppression: what matched, why, and until when."""
        record: dict[str, Any] = {"origin": self.origin, "reason": self.reason}
        for key, name in (("ident", "id"), ("rule_id", "rule_id"), ("finding_id", "finding_id"), ("client", "client"),
                          ("path", "path")):
            if (value := getattr(self, key)) not in (None, ""):
                record[name] = value
        if self.expires is not None:
            record["expires"] = self.expires.isoformat()
        return record


def _reason(raw: Any, where: str) -> str:
    """A reason as one line of plain text, a credential-shaped word withheld: it is written into
    every export of the report. Judged word by word: a sentence is not a credential for being long."""
    if not isinstance(raw, str) or not raw.strip():
        raise BaselineError(f"{where} must state a reason")
    words = "".join(char if char.isprintable() else " " for char in raw).split()
    return " ".join(sanitize.REDACTED if sanitize.secret_like(word) else word for word in words)[:MAX_REASON].rstrip()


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
    """An earlier ``discover_audit`` report, as written by ``--output``."""
    text = _read(path, MAX_BASELINE_BYTES, "--baseline")  # Its own refusals are not a JSON problem.
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        raise BaselineError(f"--baseline is not valid JSON: {path.name}") from None
    if not isinstance(document, dict) or document.get("report_type") != "discover_audit" or not all(
            isinstance(document.get(key), list) for key in ("mcp_servers", "instruction_assets", "findings")):
        raise BaselineError(f"--baseline is not a ProbeBox discovery report: {path.name}")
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
    return {key: value for key, value in hook.items() if key != "id"}


def compute_drift(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """What differs between this run and ``baseline``: nothing is fetched or opened to find out.

    Findings are compared as the reports hold them. When either report omitted some for their
    number, ``findings_truncated`` says so, since the comparison then cannot be whole.
    """
    sections = {
        "servers": _diff(_indexed(baseline.get("mcp_servers") or [], "id"),
                         _indexed(current.get("mcp_servers") or [], "id"), _server),
        "assets": _diff(_indexed(baseline.get("instruction_assets") or [], "id"),
                        _indexed(current.get("instruction_assets") or [], "id"), _asset),
        "hooks": _diff(_indexed(baseline.get("hooks") or [], "id"), _indexed(current.get("hooks") or [], "id"), _hook),
        "findings": _findings(_indexed(baseline.get("findings") or [], "finding_id"),
                              _indexed(current.get("findings") or [], "finding_id")),
    }
    total = sum(len(items) + section.get(f"{name}_omitted", 0)
                for section in sections.values() for name, items in section.items() if isinstance(items, list))
    truncated = any((report.get("coverage") or {}).get("findings_omitted") for report in (current, baseline))
    return {"baseline_generated_at": baseline.get("generated_at"), "total_changes": total, "has_drift": total > 0,
            "findings_truncated": bool(truncated), **sections}


def today() -> date:
    """The day a suppression's expiry is judged on."""
    return datetime.now(UTC).date()
