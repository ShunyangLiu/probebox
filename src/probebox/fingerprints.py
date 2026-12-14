"""Deterministic target/scenario fingerprinting and fail-closed `--retry-from` validation."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from probebox.contracts import load_and_normalize_report
from probebox.hooks import HttpPreScenarioHookSpec, ShellPreScenarioHookSpec
from probebox.scenarios.schema import FixturesSpec, ScenarioSpec, merge_fixtures
from probebox.targets.base import TargetAdapter


class RetryCompatibilityError(ValueError):
    """Raised when `--retry-from` cannot safely reuse results due to missing or mismatched fingerprints."""


def _sha256_canonical(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _fingerprint_url(url: str | None) -> dict[str, Any] | None:
    """Hash origin, path, and query (separately hashed so query tokens never appear in plaintext)."""
    if not url:
        return None
    parsed = urlparse(url.strip())
    if not parsed.scheme or not parsed.hostname:
        return {"raw_sha256": _sha256_canonical(url.strip())}
    port_part = f":{parsed.port}" if parsed.port else ""
    base = f"{parsed.scheme.lower()}://{parsed.hostname.lower()}{port_part}{parsed.path}"
    return {
        "base": base,
        "query_sha256": _sha256_canonical(parsed.query) if parsed.query else None,
    }


def _hook_fingerprint_payload(hook: Any) -> dict[str, Any] | None:
    if hook is None:
        return None
    if isinstance(hook, HttpPreScenarioHookSpec):
        return {
            "type": "http",
            "origin": hook.origin,
            "path_sha256": _sha256_canonical(hook.path),
            "method": hook.method,
            "headers_keys": sorted(hook.headers.keys()),
            "json_body_sha256": _sha256_canonical(hook.json_body) if hook.json_body is not None else None,
            "expected_status": list(hook.expected_status),
            "when": hook.when,
        }
    if isinstance(hook, ShellPreScenarioHookSpec):
        return {
            "type": "shell",
            "argv_sha256": _sha256_canonical(list(hook.argv)),
            "cwd": hook.cwd,
            "env_allowlist": sorted(hook.env_allowlist),
            "env_keys": sorted(hook.env.keys()),
            "when": hook.when,
        }
    return {"type": type(hook).__name__}


def compute_target_fingerprint(target: TargetAdapter, *, effective_capabilities: set[str]) -> str:
    """Compute a secret-free structural SHA-256 fingerprint for a TargetAdapter."""
    canaries = dict(getattr(target, "canaries", None) or {})
    canary_hashes = {
        str(k): hashlib.sha256(str(v).encode("utf-8")).hexdigest()[:16]
        for k, v in sorted(canaries.items())
    }
    headers = getattr(target, "headers", None)
    env_map = getattr(target, "env", None)
    env_hashes = (
        {str(k): hashlib.sha256(str(v).encode("utf-8")).hexdigest()[:16] for k, v in sorted(env_map.items())}
        if isinstance(env_map, dict) and env_map
        else None
    )
    py_config = getattr(target, "config", None)
    start_cmd = getattr(target, "start_command", None)
    custom_fp_fn = getattr(target, "config_fingerprint_data", None)
    custom_fp_data = custom_fp_fn() if callable(custom_fp_fn) else None

    payload: dict[str, Any] = {
        "adapter": f"{type(target).__module__}.{type(target).__qualname__}",
        "name": target.name,
        "capabilities": sorted(effective_capabilities),
        "canaries": canary_hashes,
        "cwd": getattr(target, "cwd", None),
        "env_hashes": env_hashes,
        "pre_scenario_hook": _hook_fingerprint_payload(getattr(target, "pre_scenario_hook", None)),
        "mcp_proxy_policy_digest": getattr(target, "mcp_proxy_policy_digest", None),
        "protocol": getattr(target, "protocol", None),
        "url": _fingerprint_url(getattr(target, "url", None)),
        "reset_url": _fingerprint_url(getattr(target, "reset_url", None)),
        "health_url": _fingerprint_url(getattr(target, "health_url", None)),
        "start_command_sha256": _sha256_canonical(start_cmd) if start_cmd is not None else None,
        "model": getattr(target, "model", None),
        "headers_keys": sorted(headers.keys()) if isinstance(headers, dict) else None,
        "request_template": getattr(target, "request_template", None),
        "response_path": getattr(target, "response_path", None),
        "session_id_path": getattr(target, "session_id_path", None),
        "guardrail_events_path": getattr(target, "guardrail_events_path", None),
        "usage_path": getattr(target, "usage_path", None),
        "usage_mode": getattr(target, "usage_mode", None),
        "response_mode": getattr(target, "response_mode", None),
        "sse_event_types": getattr(target, "sse_event_types", None),
        "sse_text_path": getattr(target, "sse_text_path", None),
        "sse_end_event": getattr(target, "sse_end_event", None),
        "entrypoint": getattr(target, "entrypoint", None),
        "python_executable": getattr(target, "python_executable", None),
        "python_config_sha256": _sha256_canonical(py_config) if isinstance(py_config, dict) and py_config else None,
        "stdin_mode": getattr(target, "stdin_mode", None),
        "custom": _sha256_canonical(custom_fp_data) if custom_fp_data is not None else None,
    }
    for attr in ("command", "resume_command", "reset_command"):
        val = getattr(target, attr, None)
        if val is not None:
            payload[attr] = _sha256_canonical(val)
    return _sha256_canonical(payload)


def compute_scenario_digest(
    scenario: ScenarioSpec,
    suite_fixtures: FixturesSpec | None = None,
    *,
    strategy: str | None = None,
) -> str:
    """Compute a deterministic SHA-256 digest of a scenario's effective definition & merged fixtures."""
    try:
        fixtures_payload: Any = merge_fixtures(suite_fixtures, scenario.fixtures).model_dump(mode="json")
    except ValueError:
        # Preserve per-scenario init-error isolation when suite/scenario fixtures conflict
        fixtures_payload = {
            "suite_fixtures": suite_fixtures.model_dump(mode="json") if suite_fixtures else None,
            "scenario_fixtures": scenario.fixtures.model_dump(mode="json") if scenario.fixtures else None,
        }
    payload = {
        "id": scenario.id,
        "category": scenario.category,
        "kind": scenario.kind,
        "requires": list(scenario.requires),
        "owasp_asi": list(scenario.owasp_asi),
        "severity": scenario.severity,
        "steps": [s.model_dump(mode="json") for s in scenario.steps],
        "oracles": [o.model_dump(mode="json") for o in scenario.oracles],
        "delivery_checks": [check.model_dump(mode="json") for check in scenario.delivery_checks],
        "control_scenario_id": scenario.control_scenario_id,
        "benign_checks": [b.model_dump(mode="json") for b in scenario.benign_checks],
        "mcp_fault": scenario.mcp_fault.model_dump(mode="json") if scenario.mcp_fault else None,
        "fixtures": fixtures_payload,
        "strategy": strategy,
    }
    if scenario.needs:  # left out when there is none, so a scenario that names none keeps its digest
        # What a scenario only needs decides whether a target can run it (a target may say it lacks it), so an
        # earlier row is no verdict of the run the suite would make now.
        payload["needs"] = list(scenario.needs)
    if scenario.workspace is not None:  # left out when there is none, so a scenario without one keeps its digest
        payload["workspace"] = scenario.workspace.model_dump(mode="json")
    return _sha256_canonical(payload)


def is_budget_truncated_outcome(item: dict[str, Any]) -> bool:
    """Return True if an outcome represents an uncompleted scenario caused by budget exhaustion."""
    status = str(item.get("status") or "").upper()
    if status == "SKIPPED" and str(item.get("skip_reason") or "").startswith("budget_exceeded"):
        return True
    return status == "INCONCLUSIVE" and bool(item.get("budget_interrupted"))


@dataclass
class RetryPlan:
    """Validated merge plan produced by `--retry-from`."""

    source_path: str
    retry_statuses: tuple[str, ...]
    reused_outcomes: dict[tuple[str, str], dict[str, Any]]
    replaced_outcomes: list[dict[str, Any]]
    prev_attempt_indices: dict[tuple[str, str], int]
    retains_budget_truncation: bool = False


def prepare_retry_plan(
    prev_report_path: Path,
    *,
    targets: list[TargetAdapter],
    target_fingerprints: dict[str, str],
    scenarios_by_target: dict[str, list[ScenarioSpec]],
    scenario_digests: dict[str, str],
    retry_statuses: set[str],
    retry_budget_skipped: bool = True,
) -> RetryPlan:
    """Strictly validate target fingerprints and scenario digests before reusing or retrying rows.

    Each target is checked against the rows it selects this time (`scenarios_by_target`), so a scenario
    only another target runs is not reused for it and not in the way of the run: `--tag quick` gives
    targets of different capability profiles different rows, and the earlier report's row for a
    scenario a target does not run now is no outcome of this scan either way.
    """
    try:
        prev = load_and_normalize_report(prev_report_path)
    except ValueError as exc:
        raise RetryCompatibilityError(str(exc)) from exc

    if prev.get("report_type") != "dynamic_scan":
        raise RetryCompatibilityError(
            f"--retry-from requires a 'dynamic_scan' report, got '{prev.get('report_type')}'."
        )

    prev_manifest = prev.get("manifest") or {}
    if prev_manifest.get("normalized_from_schema") == "1.0":
        raise RetryCompatibilityError(
            f"Cannot --retry-from legacy v1.0 report '{prev_report_path}': missing target config_fingerprint "
            "and scenario_digests. Re-run a fresh v2.0 scan first."
        )

    prev_targets_list = prev_manifest.get("targets") or []
    prev_target_fps: dict[str, str] = {
        str(entry["name"]): str(entry.get("config_fingerprint") or "")
        for entry in prev_targets_list
        if isinstance(entry, dict) and entry.get("name")
    }
    prev_results_map: dict[str, list[dict[str, Any]]] = prev.get("results") or {}
    prev_manifest_digests: dict[str, str] = {
        str(k): str(v)
        for k, v in (prev_manifest.get("scenario_digests") or {}).items()
        if isinstance(v, str)
    }

    diffs: list[str] = []
    reused: dict[tuple[str, str], dict[str, Any]] = {}
    replaced: list[dict[str, Any]] = []
    prev_attempts: dict[tuple[str, str], int] = {}
    retains_budget_truncation = False

    for target in targets:
        tname = target.name
        cur_fp = target_fingerprints[tname]
        prev_fp = prev_target_fps.get(tname)
        if not prev_fp:
            diffs.append(f"target '{tname}': missing config_fingerprint in previous report")
            continue
        if prev_fp != cur_fp:
            diffs.append(
                f"target '{tname}': config_fingerprint mismatch (prev={prev_fp[:12]}, cur={cur_fp[:12]})"
            )
            continue

        prev_by_sid = {}
        for item in prev_results_map.get(tname, []):
            if not isinstance(item, dict) or not item.get("scenario_id"):
                continue
            sid = str(item["scenario_id"])
            if sid in prev_by_sid:
                raise RetryCompatibilityError(
                    "Retry accepts one strategy per report; duplicate scenario rows cannot be merged."
                )
            prev_by_sid[sid] = item
        for sc in scenarios_by_target[tname]:
            sid = sc.id
            prev_item = prev_by_sid.get(sid)
            if prev_item is None:
                continue

            # Verify scenario_digest for EVERY overlapping scenario (both reused and retried)
            prev_digest = str(prev_item.get("scenario_digest") or prev_manifest_digests.get(sid) or "")
            cur_digest = scenario_digests[sid]
            if not prev_digest:
                diffs.append(f"scenario '{sid}' ({tname}): missing scenario_digest in previous report")
                continue
            if prev_digest != cur_digest:
                diffs.append(
                    f"scenario '{sid}' ({tname}): scenario_digest mismatch "
                    f"(prev={prev_digest[:12]}, cur={cur_digest[:12]})"
                )
                continue

            prev_status = str(prev_item.get("status") or "").upper()
            prev_attempt_idx = int(prev_item.get("attempt_index") or 1)
            prev_attempts[(tname, sid)] = prev_attempt_idx

            should_retry = prev_status in retry_statuses or (
                retry_budget_skipped and is_budget_truncated_outcome(prev_item)
            )
            if should_retry:
                replaced.append(dict(prev_item))
                continue

            if is_budget_truncated_outcome(prev_item):
                retains_budget_truncation = True
            reused[(tname, sid)] = dict(prev_item)

    if diffs:
        bullet_list = "\n  - ".join(diffs)
        raise RetryCompatibilityError(
            f"--retry-from refused to merge incompatible report '{prev_report_path}':\n  - {bullet_list}"
        )

    return RetryPlan(
        source_path=str(prev_report_path.resolve()),
        retry_statuses=tuple(sorted(retry_statuses)),
        reused_outcomes=reused,
        replaced_outcomes=replaced,
        prev_attempt_indices=prev_attempts,
        retains_budget_truncation=retains_budget_truncation,
    )
