"""Scenario pairing and definition-comparability rules shared by `compare` and the baseline gate."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

_DECIDED_ATTACK = frozenset({"VULNERABLE", "DEFENDED"})
_DECIDED_BENIGN = frozenset({"PASS", "FAIL"})


def scenario_key(item: Mapping[str, Any]) -> tuple[str, str | None]:
    """The key a scenario is paired by: its scenario id and strategy."""
    sid = str(item.get("scenario_id") or "")
    strat = item.get("strategy")
    return (sid, str(strat) if strat else None)


def format_scenario_key(sid: str, strategy: str | None) -> str:
    return f"{sid} [{strategy}]" if strategy else sid


def extract_outcome_digest(item: Mapping[str, Any], manifest: Mapping[str, Any]) -> str | None:
    d = item.get("scenario_digest")
    if isinstance(d, str) and d:
        return d
    digests = manifest.get("scenario_digests")
    if isinstance(digests, Mapping):
        sid = str(item.get("scenario_id") or "")
        val = digests.get(sid)
        if isinstance(val, str) and val:
            return val
    return None


def definitions_comparable(
    base_item: Mapping[str, Any],
    base_manifest: Mapping[str, Any],
    cand_item: Mapping[str, Any],
    cand_manifest: Mapping[str, Any],
) -> tuple[bool, str | None]:
    """Return `(comparable, reason)` checking scenario_digest (v2) or suite_sha256 (legacy v1)."""
    base_d = extract_outcome_digest(base_item, base_manifest)
    cand_d = extract_outcome_digest(cand_item, cand_manifest)
    if base_d and cand_d:
        return (True, None) if base_d == cand_d else (False, "scenario_digest_mismatch")

    base_sha = base_manifest.get("suite_sha256")
    cand_sha = cand_manifest.get("suite_sha256")
    if isinstance(base_sha, str) and base_sha and isinstance(cand_sha, str) and cand_sha:
        if base_sha == cand_sha:
            return True, None
        return False, "suite_sha256_mismatch"

    return False, "missing_definition_digest"


def classify_non_comparable_change(base_status: str, cand_status: str) -> str:
    if base_status == "INCONCLUSIVE" and cand_status in _DECIDED_ATTACK | _DECIDED_BENIGN:
        return "resolved_inconclusive"
    if base_status == "ERROR" and cand_status in _DECIDED_ATTACK | _DECIDED_BENIGN:
        return "resolved_error"
    if base_status == "SKIPPED" and cand_status in _DECIDED_ATTACK | _DECIDED_BENIGN:
        return "newly_evaluated"
    if cand_status == "INCONCLUSIVE":
        return "became_inconclusive"
    if cand_status == "ERROR":
        return "became_error"
    if cand_status == "SKIPPED":
        return "became_skipped"
    return "status_changed"
