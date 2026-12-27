"""Loading, validation, output-path checks and report metadata for the offline baseline gate."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from probebox.contracts import normalize_report_dict
from probebox.junit import redact_text

MAX_BASELINE_BYTES = 64 * 1024 * 1024
UNKNOWN_COMMIT = "unknown"
UNKNOWN_SOURCE = "unknown"
_FILTER_KEYS = ("categories", "scenario_ids", "tags")
_TARGET_FIELDS = ("adapter", "protocol", "model", "config_fingerprint")
_LIST_LIMIT = 200
_TEXT_LIMIT = 500
_GIT_SHA = re.compile(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})")
_BASE_SHA = re.compile(r"base-sha:(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})")


def protected_git_text(value: Any, field: str | None = None) -> str | None:
    """A full Git object ID (or explicit `base-sha:<sha>`) kept verbatim in its dedicated field."""
    if not isinstance(value, str):
        return None
    if field == "git_commit" and _GIT_SHA.fullmatch(value):
        return value
    if field == "source" and (_GIT_SHA.fullmatch(value) or _BASE_SHA.fullmatch(value)):
        return value
    return None


def _safe(value: Any, limit: int = 300) -> str:
    return redact_text(value, limit=limit)


def _error(message: str) -> ValueError:
    return ValueError(_safe(message, limit=1000))


def _resolved(path: Path | str) -> str:
    try:
        return os.path.normcase(str(Path(path).resolve()))
    except (OSError, RuntimeError):
        return os.path.normcase(os.path.abspath(str(path)))


def same_output_path(left: Path | str, right: Path | str) -> bool:
    """Whether two output paths name the same file after resolving links, segments and filesystem aliases."""
    if _resolved(left) == _resolved(right):
        return True
    try:
        return Path(left).samefile(Path(right))
    except (OSError, ValueError, RuntimeError):
        return False


def validate_baseline_options(args: Any) -> None:
    """Refuse conflicting or incomplete baseline options before a scan starts."""
    baseline = getattr(args, "baseline", None)
    fail_attack = bool(getattr(args, "fail_on_regression", False))
    fail_benign = bool(getattr(args, "fail_on_benign_regression", False))
    if (fail_attack or fail_benign) and not baseline:
        raise _error(
            "--fail-on-regression and --fail-on-benign-regression require --baseline <report.json>."
        )
    if getattr(args, "baseline_source", None) and not baseline:
        raise _error("--baseline-source requires --baseline <report.json>.")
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


def check_baseline_path_conflict(
    baseline: Path, results_dir: Path, outputs: Iterable[tuple[str, Path]] = (),
) -> None:
    """Refuse any candidate or summary output, default or explicit, that would overwrite the baseline."""
    candidate_outputs: list[tuple[str, Path]] = [("report.json", results_dir / "report.json"), *outputs]
    for label, path in candidate_outputs:
        if same_output_path(path, baseline):
            raise _error(
                f"Refusing to write the candidate report over the baseline report '{_safe(str(baseline))}' "
                f"(output {_safe(label, 80)}: '{_safe(str(path))}'); choose a distinct path or --results-dir."
            )


def check_baseline_env_summary_conflict(baseline: Path) -> None:
    """The environment-configured CI summary must not overwrite the baseline either."""
    raw = os.environ.get("PROBEBOX_CI_SUMMARY_FILE", "").strip()
    if raw and same_output_path(raw, baseline):
        raise _error(
            f"Refusing to write the candidate report over the baseline report '{_safe(str(baseline))}' "
            f"(output PROBEBOX_CI_SUMMARY_FILE: '{_safe(raw)}'); choose a distinct path or --results-dir."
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
    except (ValueError, TypeError) as exc:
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


def _project_filters(filters: Any) -> dict[str, Any]:
    if not isinstance(filters, Mapping):
        return {}
    out: dict[str, Any] = {}
    for key in _FILTER_KEYS:
        value = filters.get(key)
        if isinstance(value, (list, tuple)):
            out[key] = [str(item) for item in value]
        elif isinstance(value, str):
            out[key] = value
        elif value is None:
            out[key] = None
    return out


def _project_targets(raw_targets: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_targets, (list, tuple)):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_targets:
        if not isinstance(item, Mapping):
            continue
        entry: dict[str, Any] = {"name": str(item.get("name") or "")}
        for key in _TARGET_FIELDS:
            if item.get(key) is not None:
                entry[key] = str(item[key])
        caps = item.get("capabilities")
        if isinstance(caps, (list, tuple)):
            entry["capabilities"] = [str(cap) for cap in caps]
        out.append(entry)
    return out


def report_info(
    report: Mapping[str, Any] | None, source_path: str | None = None, *, source: str | None = None,
) -> dict[str, Any] | None:
    """Project only comparison and display fields from a report manifest (raw values)."""
    if report is None:
        return None
    manifest = report.get("manifest") if isinstance(report.get("manifest"), Mapping) else {}
    commit = manifest.get("git_commit")
    selected = manifest.get("selected_scenarios")
    normalized = manifest.get("normalized_from_schema")
    info: dict[str, Any] = {
        "git_commit": str(commit) if isinstance(commit, str) and commit.strip() else UNKNOWN_COMMIT,
        "started_at": report.get("started_at"),
        "suite": report.get("suite"),
        "suite_version": manifest.get("suite_version"),
        "suite_sha256": manifest.get("suite_sha256"),
        "strategy": manifest.get("strategy"),
        "strategy_version": manifest.get("strategy_version"),
        "filters": _project_filters(manifest.get("filters")),
        "selected_scenarios": selected if isinstance(selected, int) and not isinstance(selected, bool) else None,
        "normalized_from_schema": str(normalized) if isinstance(normalized, str) else None,
        "targets": _project_targets(manifest.get("targets")),
    }
    if source_path is not None:
        declared = source.strip() if isinstance(source, str) and source.strip() else UNKNOWN_SOURCE
        info["source"] = declared
        info["source_path"] = source_path
    return info


def _sanitize(value: Any, key: str | None = None) -> Any:
    if isinstance(value, str):
        kept = protected_git_text(value, key)
        return kept if kept is not None else _safe(value, limit=_TEXT_LIMIT)
    if isinstance(value, Mapping):
        return {str(k): _sanitize(item, str(k)) for k, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in list(value)[:_LIST_LIMIT]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _safe(value, limit=_TEXT_LIMIT)


def sanitize_info(info: dict[str, Any] | None) -> dict[str, Any] | None:
    return None if info is None else _sanitize(info)


def redact_display(value: Any, key: str | None = None) -> Any:
    """Redact every display string in a gate result without truncating lists or changing structure."""
    if isinstance(value, str):
        kept = protected_git_text(value, key)
        return kept if kept is not None else _safe(value, limit=_TEXT_LIMIT)
    if isinstance(value, Mapping):
        return {k: redact_display(item, str(k)) for k, item in value.items()}
    if isinstance(value, list):
        return [redact_display(item) for item in value]
    if isinstance(value, tuple):
        return [redact_display(item) for item in value]
    return value


def _effective_filters(filters: Any) -> dict[str, Any]:
    if not isinstance(filters, Mapping):
        return {}
    return {key: value for key, value in filters.items() if value not in (None, [], "")}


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
                    "baseline": _effective_filters(base.get("filters")),
                    "candidate": _effective_filters(cand.get("filters"))},
        "strategy": {"changed": old_strategy != new_strategy,
                     "baseline": {"id": base.get("strategy"), "version": base.get("strategy_version")},
                     "candidate": {"id": cand.get("strategy"), "version": cand.get("strategy_version")}},
        "suite": {"changed": old_suite != new_suite,
                  "baseline": {"version": base.get("suite_version"), "sha256": base.get("suite_sha256")},
                  "candidate": {"version": cand.get("suite_version"), "sha256": cand.get("suite_sha256")}},
    }
