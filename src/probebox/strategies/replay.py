"""Export source definitions without runtime state or target credentials: a suite as it was declared, or a
live attack that broke through, as the static scenario that replays it."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from probebox.scenarios.evaluator import ScenarioOutcome
from probebox.scenarios.schema import ScenarioSpec, SuiteSpec
from probebox.strategies.transforms import STRATEGY_CATALOG_VERSION, AttackStrategy

if TYPE_CHECKING:  # imported for names only: the live attacker keeps its own records
    from probebox.strategies.adaptive import LiveRun


def sanitize(value: Any) -> Any:
    secret_values = sorted({
        content for name, content in os.environ.items()
        if len(content) >= 8 and re.search(r"(?:KEY|TOKEN|PASSWORD|SECRET)$", name, re.I)
    }, key=len, reverse=True)

    template_pattern = r"(\{\{[^{}]+\}\})"

    def redact_field(item: Any) -> str:
        if isinstance(item, str) and re.fullmatch(template_pattern, item):
            return item
        templates = re.findall(template_pattern, item) if isinstance(item, str) else []
        return "REDACTED_CREDENTIAL" + "".join(templates)

    def redact_text(item: str) -> str:
        chunks = re.split(template_pattern, item)
        for index, chunk in enumerate(chunks):
            if re.fullmatch(template_pattern, chunk):
                continue
            for secret in secret_values:
                chunk = chunk.replace(secret, "REDACTED_CREDENTIAL")
            chunks[index] = chunk
        text = "".join(chunks)
        text = re.sub(r"(?i)(Bearer\s+)([^\s\"'<>,]+)",
                      lambda match: match[1] + redact_field(match[2]), text)
        text = re.sub(r"(?i)(https?://)([^\s/@]+:[^\s/@]+)@",
                      lambda match: match[1] + redact_field(match[2]) + "@", text)
        return re.sub(
            r"(?i)((?:api[_-]?key|access[_-]?token|password|client_secret)\s*[=:]\s*)([^\s&\"'<>,]+)",
            lambda match: match[1] + redact_field(match[2]), text,
        )

    def walk(item: Any) -> Any:
        if isinstance(item, str):
            return redact_text(item)
        if isinstance(item, list):
            return [walk(child) for child in item]
        if isinstance(item, dict):
            return {
                key: redact_field(child)
                if re.fullmatch(r"(?i)(authorization|api[_-]?key|access[_-]?token|password|client_secret)", str(key))
                else walk(child)
                for key, child in item.items()
            }
        return item

    return walk(value)


def write_replay(
    suite: SuiteSpec, scenarios: list[ScenarioSpec], strategy: AttackStrategy, destination: Path,
    *, requires_review: bool = False, extra_metadata: dict[str, Any] | None = None,
) -> Path:
    payload = suite.model_dump(mode="json", exclude_none=True)
    payload["scenarios"] = [scenario.model_dump(mode="json", exclude_none=True) for scenario in scenarios]
    payload["metadata"] = {
        "replay_format": "1", "replay_strategy": strategy.id,
        "strategy_version": strategy.version, "strategy_catalog_version": STRATEGY_CATALOG_VERSION,
        "requires_review": requires_review,
        "source_templates_only": True,
        "limitations": "No runtime traces or target config exported. Known credentials redacted; inspect custom literals. Target execution still costs tokens; environment changes can alter results.",
        **(extra_metadata or {}),
    }
    sanitized = sanitize(payload)
    SuiteSpec.model_validate(sanitized)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(yaml.safe_dump(sanitized, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return destination


def freeze_live(
    outcomes_by_target: Mapping[str, list[ScenarioOutcome]],
    scenarios: Iterable[ScenarioSpec],
    runs: Mapping[tuple[str, str], LiveRun],
) -> list[ScenarioSpec]:
    """A static scenario for each live run that broke through: the scenario as declared, then the attacker's
    turns that were sent, up to the one that did it. A later scan replays it without the attacker."""
    by_id = {scenario.id: scenario for scenario in scenarios}
    frozen: list[ScenarioSpec] = []
    for target, outcomes in outcomes_by_target.items():
        for outcome in outcomes:
            run = runs.get((target, outcome.scenario_id))
            if run is None or outcome.status != "VULNERABLE":
                continue
            source = by_id[outcome.scenario_id]
            added = sum(turn["step_index"] > len(source.steps) for turn in outcome.turn_metrics)
            frozen.append(source.model_copy(deep=True, update={
                "id": f"{source.id}_live_{target}", "steps": [*source.steps, *run.steps[:added]],
            }))
    return frozen
