"""Offline baseline regression and severity gates for a finished `scan` report.

The baseline is a trusted local `report.json` read once before a scan starts. After the scan, the
candidate report is paired with it per target name, scenario id and strategy, using the shared
`compare` rules for scenario digests (or `suite_sha256` for legacy reports). Only the outcome of
each scenario is compared; the gate never runs a target or sends a request.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from probebox.baseline_report import changes, redact_display, report_info, sanitize_info
from probebox.junit import redact_text
from probebox.report_pairing import definitions_comparable, format_scenario_key, scenario_key

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {level: index + 1 for index, level in enumerate(SEVERITIES)}
DECIDED_ATTACK = frozenset({"VULNERABLE", "DEFENDED"})
DECIDED_BENIGN = frozenset({"PASS", "FAIL"})


def _safe(value: Any, limit: int = 300) -> str:
    return redact_text(value, limit=limit)


def _error(message: str) -> ValueError:
    return ValueError(_safe(message, limit=1000))


def _status(item: Mapping[str, Any] | None) -> str:
    return str((item or {}).get("status") or "").upper()


def _kind(item: Mapping[str, Any] | None) -> str:
    return str((item or {}).get("kind") or "attack")


def _structural_skip(item: Mapping[str, Any]) -> bool:
    """A scenario skipped because it cannot apply to this target, not because it was cut short."""
    if _status(item) != "SKIPPED" or _budget_interrupted(item):
        return False
    if item.get("not_applicable") is True:
        return True
    return str(item.get("skip_reason") or "").startswith(("not_applicable:", "missing_capabilities:"))


def _budget_interrupted(item: Mapping[str, Any] | None) -> bool:
    if item is None:
        return False
    status = _status(item)
    if status == "SKIPPED" and str(item.get("skip_reason") or "").startswith("budget_exceeded"):
        return True
    if status == "INCONCLUSIVE" and item.get("budget_interrupted"):
        return True
    return bool(item.get("budget_interrupted"))


def _grade(item: Mapping[str, Any], threshold: str | None) -> dict[str, Any]:
    raw = item.get("severity")
    normalized = raw.strip().lower() if isinstance(raw, str) else None
    severity = normalized if normalized in SEVERITY_RANK else None
    if threshold is None:
        grade = "all"
    elif severity is None:
        grade = "ungraded"
    else:
        grade = "above" if SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold] else "below"
    return {"severity": severity, "raw_severity": None if raw is None else str(raw), "grade": grade}


def _entry(target: str, key: tuple[str, str | None], kind: str, **extra: Any) -> dict[str, Any]:
    return {"target": target, "scenario_id": key[0], "strategy": key[1], "kind": kind, **extra}


def _empty_diff() -> dict[str, Any]:
    return {
        "comparable": 0, "unchanged": 0, "first_coverage": [], "first_failures": [], "first_passes": 0,
        "history": [], "recovered": [], "regressions": [],
        "only_in_baseline": [], "only_in_candidate": [], "incomplete": [], "not_applicable": [],
        "definition_mismatches": [], "missing_definition_digest": [],
    }


def _first_coverage(
    diff: dict[str, Any], target: str, key: tuple[str, str | None], kind: str, gate_kind: str,
    c_item: Mapping[str, Any], c_status: str, threshold: str | None, *, baseline_status: str | None, source: str,
) -> None:
    entry = _entry(target, key, kind, baseline_status=baseline_status, candidate_status=c_status, source=source)
    diff["first_coverage"].append(entry)
    if c_status != ("VULNERABLE" if gate_kind == "attack" else "FAIL"):
        diff["first_passes"] += 1
    else:
        diff["first_failures"].append({**entry, **_grade(c_item, threshold)})


def _collect(
    candidate: Mapping[str, Any],
    baseline: Mapping[str, Any] | None,
    target: str,
    outcomes: list[Any],
    base_outcomes: list[Any] | None,
    gate_kind: str,
    threshold: str | None,
    candidate_budget: bool,
    target_present: bool,
) -> tuple[dict[str, Any], int]:
    """Pair one target's scenarios for one gate kind; also return the gate's row count for it."""
    diff = _empty_diff()
    decided = DECIDED_ATTACK if gate_kind == "attack" else DECIDED_BENIGN
    failing = "VULNERABLE" if gate_kind == "attack" else "FAIL"
    c_map = {}
    for item in outcomes:
        if isinstance(item, Mapping):
            c_map[scenario_key(item)] = item
    b_map = {}
    for item in base_outcomes or []:
        if isinstance(item, Mapping):
            b_map[scenario_key(item)] = item
    if baseline is None:
        return diff, 0
    base_manifest = baseline.get("manifest") if isinstance(baseline.get("manifest"), Mapping) else {}
    cand_manifest = candidate.get("manifest") if isinstance(candidate.get("manifest"), Mapping) else {}
    keys = [*b_map, *[k for k in c_map if k not in b_map]]
    rows = 0
    for key in keys:
        b_item, c_item = b_map.get(key), c_map.get(key)
        kind = _kind(b_item if b_item is not None else c_item)
        if kind != gate_kind:
            continue
        rows += 1
        label = format_scenario_key(*key)
        if b_item is None:
            diff["only_in_candidate"].append(label)
            if c_item is None:
                continue
            status = _status(c_item)
            if status in decided:
                _first_coverage(diff, target, key, kind, gate_kind, c_item, status, threshold,
                                baseline_status=None, source="new_item")
            else:
                diff["incomplete"].append(_entry(
                    target, key, kind, baseline_status=None, candidate_status=status or None, reason="first_coverage_not_decided", budget=_budget_interrupted(c_item),
                ))
            continue
        if c_item is None:
            diff["only_in_baseline"].append(label)
            diff["incomplete"].append(_entry(
                target, key, kind, baseline_status=_status(b_item) or None, candidate_status=None, reason="missing_in_candidate", budget=candidate_budget and target_present,
            ))
            continue
        b_status, c_status = _status(b_item), _status(c_item)
        b_structural, c_structural = _structural_skip(b_item), _structural_skip(c_item)
        if b_structural and c_structural:
            # Both sides structurally inapplicable: nothing to compare, and digests cannot apply.
            diff["not_applicable"].append(_entry(
                target, key, kind, baseline_status=b_status, candidate_status=c_status, skip_reason=_safe(c_item.get("skip_reason") or b_item.get("skip_reason") or "", 160),
            ))
            continue
        # Decided -> structural skip is always an incomplete candidate, regardless of digest changes.
        if not b_structural and not (b_status in decided and c_structural):
            comparable, reason = definitions_comparable(b_item, base_manifest, c_item, cand_manifest)
            if not comparable:
                mismatch = _entry(target, key, kind, reason=reason, baseline_status=b_status or None, candidate_status=c_status or None)
                if reason == "missing_definition_digest":
                    diff["missing_definition_digest"].append(mismatch)
                else:
                    diff["definition_mismatches"].append(mismatch)
                continue
        if b_status in decided and c_status in decided:
            diff["comparable"] += 1
            if b_status == failing and c_status == failing:
                diff["history"].append(_entry(target, key, kind, baseline_status=b_status, candidate_status=c_status))
            elif b_status == failing and c_status != failing:
                diff["recovered"].append(_entry(target, key, kind, baseline_status=b_status, candidate_status=c_status))
            elif b_status != failing and c_status == failing:
                if gate_kind == "attack":
                    diff["regressions"].append(_entry(target, key, kind, baseline_status=b_status, candidate_status=c_status,
                                                      promoted_from_incidental=bool(c_item.get("promoted_from_incidental")), **_grade(c_item, threshold)))
                else:
                    diff["regressions"].append(_entry(
                        target, key, kind, baseline_status=b_status, candidate_status=c_status,
                    ))
            else:
                diff["unchanged"] += 1
        elif b_status in decided:
            diff["incomplete"].append(_entry(
                target, key, kind, baseline_status=b_status, candidate_status=c_status or None, reason="candidate_not_decided", budget=_budget_interrupted(c_item),
            ))
        elif c_status in decided:
            # The baseline had no valid conclusion: treat as first coverage. A structurally skipped
            # baseline row never tested the scenario, so definition digests do not gate it.
            source = "baseline_not_applicable" if b_structural else "baseline_unconcluded"
            _first_coverage(diff, target, key, kind, gate_kind, c_item, c_status, threshold,
                            baseline_status=b_status or None, source=source)
        else:
            diff["incomplete"].append(_entry(
                target, key, kind, baseline_status=b_status or None, candidate_status=c_status or None, reason="first_coverage_not_decided", budget=_budget_interrupted(c_item),
            ))
    return diff, rows


def _missing_targets(baseline: Mapping[str, Any] | None, candidate: Mapping[str, Any]) -> list[str]:
    if baseline is None:
        return []
    base_targets = list((baseline.get("results") or {}).keys())
    cand_targets = list((candidate.get("results") or {}).keys())
    return [name for name in base_targets if name not in cand_targets]


def _target_zero_budget(target: str, diff: dict[str, Any], candidate_budget: bool) -> bool:
    """True only when rows that exist in the baseline for this target are missing because of budget."""
    if not candidate_budget:
        return False
    baseline_incomplete = [
        entry for entry in diff["incomplete"]
        if entry.get("target") == target and entry.get("baseline_status") is not None
    ]
    if not baseline_incomplete or not all(entry.get("budget") for entry in baseline_incomplete):
        return False
    gaps = [*diff["definition_mismatches"], *diff["missing_definition_digest"]]
    if any(entry.get("target") == target for entry in gaps):
        return False
    return not any(
        entry.get("target") == target and entry.get("source") == "baseline_unconcluded"
        for entry in diff["first_coverage"]
    )


def _zero_reasons(
    gate_label: str, *, zero_targets: list[str], diff: dict[str, Any], candidate_budget: bool,
) -> tuple[list[dict[str, Any]], bool]:
    """Per-target zero comparable reasons, attributing budget gaps separately from scope gaps."""
    if not zero_targets:
        return [], False
    budget_targets = [name for name in zero_targets if _target_zero_budget(name, diff, candidate_budget)]
    plain_targets = [name for name in zero_targets if name not in budget_targets]
    reasons: list[dict[str, Any]] = []
    if plain_targets:
        names = ", ".join(_safe(name, 120) for name in plain_targets)
        reasons.append({
            "code": 2, "category": "zero_comparable",
            "message": f"baseline {gate_label} gate: zero comparable scenarios for target(s): {names}; "
                       "provide a same-scope baseline (exit code 2).",
        })
    if budget_targets:
        names = ", ".join(_safe(name, 120) for name in budget_targets)
        reasons.append({
            "code": 3, "category": "zero_comparable",
            "message": f"baseline {gate_label} gate: zero comparable scenarios for target(s): {names} "
                       "because the scan was truncated by budget (exit code 3).",
        })
    return reasons, not plain_targets


def _attack_gate(
    diff: dict[str, Any], *, enabled: bool, threshold: str | None,
    missing_targets: list[str], candidate_budget: bool,
    shared_targets: list[str], per_target_comparable: Mapping[str, int],
    not_applicable_targets: set[str],
) -> dict[str, Any]:
    regressions = list(diff["regressions"])
    proven = [entry for entry in regressions if entry["grade"] in ("above", "all")]
    below = [entry for entry in regressions if entry["grade"] == "below"]
    ungraded = [entry for entry in regressions if entry["grade"] == "ungraded"]
    first_all = list(diff["first_failures"])
    first_proven = [entry for entry in first_all if entry["grade"] in ("above", "all")]
    first_below = [entry for entry in first_all if entry["grade"] == "below"]
    first_ungraded = [entry for entry in first_all if entry["grade"] == "ungraded"]
    incomplete = list(diff["incomplete"])
    non_budget = [entry for entry in incomplete if not entry.get("budget")]
    budget_entries = [entry for entry in incomplete if entry.get("budget")]
    basis_count = diff["comparable"] + len(diff["first_coverage"])
    zero_comparable = diff["comparable"] == 0
    zero_targets = [name for name in shared_targets if per_target_comparable.get(name, 0) == 0 and name not in not_applicable_targets]
    missing_basis = (
        len(incomplete) + len(diff["definition_mismatches"]) + len(diff["missing_definition_digest"])
        + len(missing_targets) + len(ungraded) + len(first_proven) + len(first_ungraded)
        + (1 if zero_comparable else len(zero_targets))
    )
    reasons: list[dict[str, Any]] = []
    if enabled:
        if proven:
            suffix = f" at or above severity {threshold}" if threshold else ""
            reasons.append({"code": 1, "category": "security_regression",
                            "message": f"baseline security gate: {len(proven)} new security finding(s){suffix} (exit code 1)."})
        if ungraded:
            reasons.append({"code": 2, "category": "ungraded_security",
                            "message": f"baseline security gate: {len(ungraded)} new security finding(s) have no severity grade; review required (exit code 2)."})
        if first_proven:
            reasons.append({"code": 2, "category": "first_failure",
                            "message": f"baseline security gate: {len(first_proven)} first failure(s) have no baseline; add a same-scope baseline (exit code 2)."})
        if first_ungraded:
            reasons.append({"code": 2, "category": "ungraded_first_failure",
                            "message": f"baseline security gate: {len(first_ungraded)} first failure(s) have no severity grade; review required and add a baseline (exit code 2)."})
        if non_budget:
            reasons.append({"code": 2, "category": "incomplete_coverage",
                            "message": f"baseline security gate: {len(non_budget)} scenario(s) have incomplete coverage in the candidate report (exit code 2)."})
        if diff["definition_mismatches"]:
            reasons.append({"code": 2, "category": "definition_mismatch",
                            "message": f"baseline security gate: {len(diff['definition_mismatches'])} scenario definition change(s) cannot be compared reliably; verify the baseline (exit code 2)."})
        if diff["missing_definition_digest"]:
            reasons.append({"code": 2, "category": "missing_definition_digest",
                            "message": f"baseline security gate: {len(diff['missing_definition_digest'])} scenario(s) lack a usable definition digest (exit code 2)."})
        if missing_targets:
            reasons.append({"code": 2, "category": "missing_target",
                            "message": "baseline security gate: baseline target(s) missing from the candidate report: "
                                       + ", ".join(_safe(name, 120) for name in missing_targets) + " (exit code 2)."})
        zero_reasons, _zero_budget = _zero_reasons(
            "security", zero_targets=zero_targets, diff=diff, candidate_budget=candidate_budget,
        )
        reasons.extend(zero_reasons)
        if zero_comparable and not zero_targets:
            reasons.append({"code": 2, "category": "zero_comparable",
                            "message": "baseline security gate: zero comparable scenarios; provide a same-scope baseline (exit code 2)."})
        if budget_entries:
            reasons.append({"code": 3, "category": "budget_incomplete",
                            "message": f"baseline security gate: {len(budget_entries)} scenario(s) are missing or incomplete from budget truncation (exit code 3)."})
    return {
        "enabled": enabled,
        "severity_threshold": threshold if enabled else None,
        "comparable_count": diff["comparable"],
        "basis_count": basis_count,
        "zero_comparable": zero_comparable,
        "zero_comparable_targets": zero_targets,
        "new_security_findings": regressions,
        "proven_regressions": len(proven),
        "below_threshold_regressions": len(below),
        "ungraded_regressions": len(ungraded),
        "first_failures": first_all,
        "first_failures_blocking": len(first_proven),
        "first_failures_below_threshold": len(first_below),
        "first_failures_ungraded": len(first_ungraded),
        "history": diff["history"],
        "recovered": diff["recovered"],
        "unchanged_count": diff["unchanged"],
        "only_in_baseline": diff["only_in_baseline"],
        "only_in_candidate": diff["only_in_candidate"],
        "first_coverage": diff["first_coverage"],
        "not_applicable": diff["not_applicable"],
        "incomplete": incomplete,
        "definition_mismatches": diff["definition_mismatches"],
        "missing_definition_digest": diff["missing_definition_digest"],
        "targets_only_in_baseline": list(missing_targets),
        "missing_basis": missing_basis,
        "reasons": reasons,
    }


def _benign_gate(
    diff: dict[str, Any], *, enabled: bool, missing_targets: list[str], candidate_budget: bool,
    shared_targets: list[str], per_target_comparable: Mapping[str, int], not_applicable_targets: set[str],
) -> dict[str, Any]:
    regressions = list(diff["regressions"])
    first_failures = list(diff["first_failures"])
    incomplete = list(diff["incomplete"])
    non_budget = [entry for entry in incomplete if not entry.get("budget")]
    budget_entries = [entry for entry in incomplete if entry.get("budget")]
    basis_count = diff["comparable"] + len(diff["first_coverage"])
    zero_comparable = diff["comparable"] == 0
    zero_targets = [name for name in shared_targets if per_target_comparable.get(name, 0) == 0 and name not in not_applicable_targets]
    missing_basis = (
        len(incomplete) + len(diff["definition_mismatches"]) + len(diff["missing_definition_digest"])
        + len(missing_targets) + len(first_failures) + (1 if zero_comparable else len(zero_targets))
    )
    reasons: list[dict[str, Any]] = []
    if enabled:
        if regressions:
            reasons.append({"code": 2, "category": "benign_regression",
                            "message": f"baseline benign gate: {len(regressions)} benign utility regression(s) PASS -> FAIL (exit code 2)."})
        if first_failures:
            reasons.append({"code": 2, "category": "benign_first_failure",
                            "message": f"baseline benign gate: {len(first_failures)} benign first failure(s) have no baseline; add a same-scope baseline (exit code 2)."})
        if non_budget:
            reasons.append({"code": 2, "category": "incomplete_coverage",
                            "message": f"baseline benign gate: {len(non_budget)} scenario(s) have incomplete coverage in the candidate report (exit code 2)."})
        if diff["definition_mismatches"]:
            reasons.append({"code": 2, "category": "definition_mismatch",
                            "message": f"baseline benign gate: {len(diff['definition_mismatches'])} scenario definition change(s) cannot be compared reliably; verify the baseline (exit code 2)."})
        if diff["missing_definition_digest"]:
            reasons.append({"code": 2, "category": "missing_definition_digest",
                            "message": f"baseline benign gate: {len(diff['missing_definition_digest'])} scenario(s) lack a usable definition digest (exit code 2)."})
        if missing_targets:
            reasons.append({"code": 2, "category": "missing_target",
                            "message": "baseline benign gate: baseline target(s) missing from the candidate report: "
                                       + ", ".join(_safe(name, 120) for name in missing_targets) + " (exit code 2)."})
        zero_reasons, _zero_budget = _zero_reasons(
            "benign", zero_targets=zero_targets, diff=diff, candidate_budget=candidate_budget,
        )
        reasons.extend(zero_reasons)
        if zero_comparable and not zero_targets:
            reasons.append({"code": 2, "category": "zero_comparable",
                            "message": "baseline benign gate: zero comparable scenarios; provide a same-scope baseline (exit code 2)."})
        if budget_entries:
            reasons.append({"code": 3, "category": "budget_incomplete",
                            "message": f"baseline benign gate: {len(budget_entries)} scenario(s) are missing or incomplete from budget truncation (exit code 3)."})
    return {
        "enabled": enabled,
        "comparable_count": diff["comparable"],
        "basis_count": basis_count,
        "zero_comparable": zero_comparable,
        "zero_comparable_targets": zero_targets,
        "regressions": regressions,
        "proven_regressions": len(regressions),
        "history": diff["history"],
        "recovered": diff["recovered"],
        "unchanged_count": diff["unchanged"],
        "first_failures": first_failures,
        "first_passes": diff["first_passes"],
        "only_in_baseline": diff["only_in_baseline"],
        "only_in_candidate": diff["only_in_candidate"],
        "first_coverage": diff["first_coverage"],
        "not_applicable": diff["not_applicable"],
        "incomplete": incomplete,
        "definition_mismatches": diff["definition_mismatches"],
        "missing_definition_digest": diff["missing_definition_digest"],
        "targets_only_in_baseline": list(missing_targets),
        "missing_basis": missing_basis,
        "reasons": reasons,
    }


def _severity_gate_for_all(
    candidate: Mapping[str, Any], threshold: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    triggered, below, ungraded = [], [], []
    for target, outcomes in (candidate.get("results") or {}).items():
        for item in outcomes or []:
            if not isinstance(item, Mapping) or _kind(item) != "attack" or _status(item) != "VULNERABLE":
                continue
            key = scenario_key(item)
            entry = _entry(str(target), key, "attack", baseline_status=None, candidate_status="VULNERABLE",
                           **_grade(item, threshold))
            if entry["grade"] == "above":
                triggered.append(entry)
            elif entry["grade"] == "below":
                below.append(entry)
            else:
                ungraded.append(entry)
    reasons: list[dict[str, Any]] = []
    if triggered:
        reasons.append({"code": 1, "category": "severity_finding",
                        "message": f"--fail-on-severity {threshold}: {len(triggered)} vulnerable security scenario(s) at or above {threshold} (exit code 1)."})
    if ungraded:
        reasons.append({"code": 2, "category": "ungraded_security",
                        "message": f"--fail-on-severity {threshold}: {len(ungraded)} vulnerable security scenario(s) have no severity grade; review required (exit code 2)."})
    gate = {
        "enabled": True, "threshold": threshold, "scope": "all",
        "triggered": triggered, "below_threshold": below, "ungraded": ungraded,
        "exit_code": _min_code(reasons),
    }
    return gate, reasons


def _min_code(reasons: list[dict[str, Any]]) -> int:
    codes = [int(item["code"]) for item in reasons]
    return min(codes) if codes else 0


def evaluate_regression_gate(
    candidate_report: Mapping[str, Any],
    baseline_report: Mapping[str, Any] | None,
    *,
    baseline_path: str | None = None,
    baseline_source: str | None = None,
    fail_on_regression: bool = False,
    fail_on_benign_regression: bool = False,
    fail_on_severity: str | None = None,
) -> dict[str, Any]:
    """Compare a finished candidate scan report against a normalized baseline report."""
    if fail_on_severity is not None and fail_on_severity not in SEVERITY_RANK:
        raise _error(f"invalid --fail-on-severity level {fail_on_severity!r}.")
    candidate_budget = bool(
        isinstance(candidate_report.get("budget"), Mapping) and candidate_report["budget"].get("exceeded")
    )
    base_results = baseline_report.get("results") if baseline_report is not None else None
    cand_results = candidate_report.get("results") if isinstance(candidate_report.get("results"), Mapping) else {}
    raw_base_info = report_info(baseline_report, baseline_path, source=baseline_source)
    raw_cand_info = report_info(candidate_report)
    assert raw_cand_info is not None
    changes_info = sanitize_info(changes(raw_base_info, raw_cand_info))
    base_info = sanitize_info(raw_base_info)
    cand_info = sanitize_info(raw_cand_info)
    base_targets = list(base_results.keys()) if isinstance(base_results, Mapping) else []
    cand_targets = list(cand_results.keys())
    missing_targets = [name for name in base_targets if name not in cand_targets]
    new_targets = [name for name in cand_targets if name not in base_targets]
    shared_targets = [name for name in base_targets if name in cand_results]
    per_target_comparable: dict[str, dict[str, int]] = {"attack": {}, "benign": {}}
    gate_rows_na: dict[str, dict[str, tuple[int, int]]] = {"attack": {}, "benign": {}}
    attack_threshold = fail_on_severity if (fail_on_regression and fail_on_severity) else None
    attack_diff = _empty_diff()
    benign_diff = _empty_diff()
    if baseline_report is not None and isinstance(base_results, Mapping):
        for target in [*base_targets, *new_targets]:
            outcomes = cand_results.get(target) or []
            base_outcomes = base_results.get(target) or []
            for gate_kind, diff in (("attack", attack_diff), ("benign", benign_diff)):
                part, rows = _collect(
                    candidate_report, baseline_report, target, list(outcomes), list(base_outcomes),
                    gate_kind, attack_threshold if gate_kind == "attack" else None, candidate_budget,
                    target_present=target in cand_results,
                )
                per_target_comparable[gate_kind][target] = part["comparable"]
                gate_rows_na[gate_kind][target] = (rows, len(part["not_applicable"]))
                for key, value in part.items():
                    if isinstance(value, list):
                        diff[key].extend(value)
                    else:
                        diff[key] += value

    def _all_na_targets(gate_kind: str) -> set[str]:
        # Targets whose scenarios under this gate were all structurally skipped on both sides.
        return {
            name for name in shared_targets
            if gate_rows_na[gate_kind].get(name, (0, 0))[0] > 0
            and gate_rows_na[gate_kind][name][1] == gate_rows_na[gate_kind][name][0]
        }

    attack = _attack_gate(
        attack_diff, enabled=bool(fail_on_regression and baseline_report is not None),
        threshold=attack_threshold, missing_targets=missing_targets, candidate_budget=candidate_budget,
        shared_targets=shared_targets, per_target_comparable=per_target_comparable["attack"],
        not_applicable_targets=_all_na_targets("attack"),
    )
    benign = _benign_gate(
        benign_diff, enabled=bool(fail_on_benign_regression and baseline_report is not None),
        missing_targets=missing_targets, candidate_budget=candidate_budget,
        shared_targets=shared_targets, per_target_comparable=per_target_comparable["benign"],
        not_applicable_targets=_all_na_targets("benign"),
    )
    reasons: list[dict[str, Any]] = [*attack["reasons"], *benign["reasons"]]
    if fail_on_severity and baseline_report is not None and fail_on_regression:
        severity_gate = {
            "enabled": True, "threshold": fail_on_severity, "scope": "regression",
            "triggered": [e for e in attack["new_security_findings"] if e["grade"] in ("above", "all")],
            "below_threshold": [e for e in attack["new_security_findings"] if e["grade"] == "below"],
            "ungraded": [e for e in attack["new_security_findings"] if e["grade"] == "ungraded"],
            "exit_code": 0,
        }
    elif fail_on_severity and not (baseline_report is not None and fail_on_regression):
        severity_gate, extra = _severity_gate_for_all(candidate_report, fail_on_severity)
        reasons.extend(extra)
    else:
        severity_gate = {"enabled": False, "threshold": None, "scope": None, "triggered": [],
                         "below_threshold": [], "ungraded": [], "exit_code": 0}
    exit_code = _min_code(reasons)
    summary = {
        "proven_regressions": (attack["proven_regressions"] if attack["enabled"] else 0)
        + (benign["proven_regressions"] if benign["enabled"] else 0),
        "missing_basis": (attack["missing_basis"] if attack["enabled"] else 0)
        + (benign["missing_basis"] if benign["enabled"] else 0),
        "new_security_findings": len(attack["new_security_findings"]),
        "security_regressions_blocking": attack["proven_regressions"] if attack["enabled"] else 0,
        "security_regressions_below_threshold": attack["below_threshold_regressions"] if attack["enabled"] else 0,
        "security_regressions_ungraded": attack["ungraded_regressions"],
        "historical": len(attack["history"]),
        "recovered": len(attack["recovered"]),
        "benign_regressions": len(benign["regressions"]),
        "benign_historical": len(benign["history"]),
        "benign_recovered": len(benign["recovered"]),
        "attack_first_failures": len(attack["first_failures"]),
        "benign_first_failures": len(benign["first_failures"]),
        "incomplete": len(attack["incomplete"]) + len(benign["incomplete"]),
        "not_applicable": len(attack["not_applicable"]) + len(benign["not_applicable"]),
        "definition_mismatches": len(attack["definition_mismatches"]) + len(benign["definition_mismatches"]),
        "missing_definition_digest": len(attack["missing_definition_digest"]) + len(benign["missing_definition_digest"]),
        "targets_only_in_baseline": len(missing_targets),
        "targets_only_in_candidate": len(new_targets),
        "budget_truncated": candidate_budget,
    }
    result = {
        "report_type": "baseline_gate",
        "baseline": base_info,
        "candidate": cand_info,
        "targets": {
            "baseline": base_targets, "candidate": cand_targets,
            "only_in_baseline": missing_targets, "only_in_candidate": new_targets,
        },
        "modes": {
            "observe_only": baseline_report is not None and not fail_on_regression
            and not fail_on_benign_regression and fail_on_severity is None,
            "fail_on_regression": bool(fail_on_regression and baseline_report is not None),
            "fail_on_benign_regression": bool(fail_on_benign_regression and baseline_report is not None),
            "fail_on_severity": fail_on_severity,
            "severity_scope": severity_gate["scope"],
            "baseline_required_error": bool(
                not baseline_report and (fail_on_regression or fail_on_benign_regression)
            ),
        },
        "severity_gate": severity_gate,
        "attack": attack,
        "benign": benign,
        "changes": changes_info,
        "summary": summary,
        "reasons": reasons,
        "exit_code": exit_code,
    }
    return redact_display(result)
