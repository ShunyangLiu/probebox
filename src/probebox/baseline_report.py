"""Loading, validation and report metadata for the offline baseline comparison gate."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from probebox.contracts import normalize_report_dict
from probebox.junit import redact_text

MAX_BASELINE_BYTES = 64 * 1024 * 1024
UNKNOWN_COMMIT = "unknown"


def _safe(value: Any, limit: int = 300) -> str:
    return redact_text(value, limit=limit)


def _error(message: str) -> ValueError:
    return ValueError(_safe(message, limit=1000))


def validate_baseline_options(args: Any) -> None:
    """Refuse conflicting or incomplete baseline options before a scan starts."""
    baseline = getattr(args, "baseline", None)
    fail_attack = bool(getattr(args, "fail_on_regression", False))
    fail_benign = bool(getattr(args, "fail_on_benign_regression", False))
    if (fail_attack or fail_benign) and not baseline:
        raise _error(
            "--fail-on-regression and --fail-on-benign-regression require --baseline <report.json>."
        )
    if baseline:
        conflicts = [
            flag for flag, given in (
                ("--dry-run", getattr(args, "dry_run", False)),
                ("--retry-from", getattr(args, "retry_from", None)),
                ("--attacker-model", getattr(args, "attacker_model", None)),
            ) if given
        ]
        if conflicts:
            raise _error(
                "--baseline compares a completed scan report and cannot be combined with "
                + ", ".join(conflicts) + "."
            )


def check_baseline_path_conflict(baseline: Path, results_dir: Path) -> None:
    """The candidate report must not overwrite the trusted baseline path."""
    if (results_dir / "report.json").resolve() == baseline.resolve():
        raise _error(
            f"Refusing to write the candidate report over the baseline report '{_safe(str(baseline))}'; "
            "choose a distinct --results-dir."
        )


def load_baseline_report(path: Path) -> dict[str, Any]:
    """Read and validate a baseline scan report within the size limit; raise ValueError on any defect."""
    shown = _safe(str(path))
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_BASELINE_BYTES + 1)
    except OSError as exc:
        raise _error(f"baseline report '{shown}' could not be read: {_safe(exc)}") from exc
    if len(data) > MAX_BASELINE_BYTES:
        raise _error(
            f"baseline report '{shown}' exceeds the {MAX_BASELINE_BYTES}-byte ({MAX_BASELINE_BYTES // (1024 * 1024)} MiB) limit."
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _error(f"baseline report '{shown}' is not valid UTF-8: {_safe(exc)}") from exc
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise _error(f"baseline report '{shown}' is not valid JSON: {_safe(exc)}") from exc
    try:
        report = normalize_report_dict(raw)
    except ValueError as exc:
        raise _error(f"baseline report '{shown}' is not a valid ProbeBox scan report: {_safe(exc)}") from exc
    if report.get("report_type") != "dynamic_scan":
        raise _error(
            f"baseline report '{shown}' has report_type={report.get('report_type')!r}; "
            "only 'dynamic_scan' scan reports can be used as a baseline."
        )
    results = report.get("results")
    if not isinstance(results, Mapping) or not results:
        raise _error(f"baseline report '{shown}' contains no target results.")
    return report



def report_info(report: Mapping[str, Any] | None, source_path: str | None = None) -> dict[str, Any] | None:
    if report is None:
        return None
    manifest = report.get("manifest") if isinstance(report.get("manifest"), Mapping) else {}
    commit = manifest.get("git_commit")
    info: dict[str, Any] = {
        "git_commit": str(commit) if isinstance(commit, str) and commit.strip() else UNKNOWN_COMMIT,
        "started_at": report.get("started_at"),
        "suite": report.get("suite"),
        "suite_version": manifest.get("suite_version"),
        "suite_sha256": manifest.get("suite_sha256"),
        "strategy": manifest.get("strategy"),
        "strategy_version": manifest.get("strategy_version"),
        "filters": manifest.get("filters") if isinstance(manifest.get("filters"), Mapping) else {},
        "selected_scenarios": manifest.get("selected_scenarios"),
        "normalized_from_schema": manifest.get("normalized_from_schema"),
        "targets": [dict(item) for item in manifest.get("targets") or [] if isinstance(item, Mapping)],
    }
    if source_path is not None:
        info["source_path"] = _safe(source_path, limit=500)
    return info


def _effective_filters(filters: Any) -> dict[str, Any]:
    return {key: value for key, value in dict(filters or {}).items() if value not in (None, [], "")}


def changes(base: dict[str, Any] | None, cand: dict[str, Any]) -> dict[str, Any]:
    if base is None:
        return {"models": [], "configs": [], "filters": {"changed": False},
                "strategy": {"changed": False}, "suite": {"changed": False}}
    base_targets = {str(item.get("name")): item for item in base.get("targets") or []}
    cand_targets = {str(item.get("name")): item for item in cand.get("targets") or []}
    models: list[dict[str, Any]] = []
    configs: list[dict[str, Any]] = []
    for name in [*base_targets, *[n for n in cand_targets if n not in base_targets]]:
        old, new = base_targets.get(name), cand_targets.get(name)
        if old is None or new is None:
            continue
        old_model, new_model = old.get("model") or UNKNOWN_COMMIT, new.get("model") or UNKNOWN_COMMIT
        if old_model != new_model:
            models.append({"target": name, "baseline": old_model, "candidate": new_model})
        fields = []
        for field in ("config_fingerprint", "adapter", "protocol"):
            if old.get(field) != new.get(field):
                fields.append(field)
        if sorted(old.get("capabilities") or []) != sorted(new.get("capabilities") or []):
            fields.append("capabilities")
        if fields:
            configs.append({"target": name, "fields": fields})
    old_strategy = (base.get("strategy"), base.get("strategy_version"))
    new_strategy = (cand.get("strategy"), cand.get("strategy_version"))
    old_suite = (base.get("suite_version"), base.get("suite_sha256"))
    new_suite = (cand.get("suite_version"), cand.get("suite_sha256"))
    return {
        "models": models,
        "configs": configs,
        "filters": {"changed": _effective_filters(base.get("filters")) != _effective_filters(cand.get("filters")),
                    "baseline": base.get("filters") or {}, "candidate": cand.get("filters") or {}},
        "strategy": {"changed": old_strategy != new_strategy,
                     "baseline": {"id": base.get("strategy"), "version": base.get("strategy_version")},
                     "candidate": {"id": cand.get("strategy"), "version": cand.get("strategy_version")}},
        "suite": {"changed": old_suite != new_suite,
                  "baseline": {"version": base.get("suite_version"), "sha256": base.get("suite_sha256")},
                  "candidate": {"version": cand.get("suite_version"), "sha256": cand.get("suite_sha256")}},
    }


