"""Export source definitions without runtime state or target credentials: a suite as it was declared, or a
live attack that broke through, as the static scenario that replays it."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from probebox._safefs import atomic_write
from probebox.scenarios.encoded_canary import mask_canary
from probebox.scenarios.evaluator import ScenarioOutcome
from probebox.scenarios.evaluator_render import template_replacements
from probebox.scenarios.schema import ATTACK_TEXT_PLACEHOLDER, ScenarioSpec, SuiteSpec
from probebox.strategies.transforms import STRATEGY_CATALOG_VERSION, AttackStrategy, get_strategy
from probebox.strategies.variant import ScenarioVariantStrategy

if TYPE_CHECKING:  # imported for names only: the live attacker keeps its own records
    from probebox.strategies.adaptive import AdaptiveStrategy, LiveRun

# What a suite template may hold: the placeholders its rendering fills in, and the mark of the text a strategy
# transforms. A canary a target names itself is one as well, for the scan that target is in.
_PLACEHOLDERS = frozenset(template_replacements("")) | {ATTACK_TEXT_PLACEHOLDER}


def sanitize(value: Any, secrets: Iterable[str] = (), canaries: Iterable[Mapping[str, str]] = ()) -> Any:
    """`value` with credentials redacted and template placeholders kept.

    Known to it are the environment's credentials, every value in `secrets` and each target's canaries in
    `canaries`, by name: wherever a definition or a turn writes one as a literal, as a key as in a value, plainly
    or as a regex writes it escaped, and in the base64, URL and hex forms it may have been encoded in. Kept as
    written is what fills a suite's templates when it is rendered —
    `{{ATTACK_TEXT}}`, the probe's URLs, a canary under its name — as each target in `canaries` names them as
    well. Any other `{{...}}` is text like any other: a known value is redacted in it as anywhere else.
    """
    placeholders, monitored = set(_PLACEHOLDERS), set()
    for declared in canaries:
        table = template_replacements("", canaries=declared)
        placeholders.update(table)
        monitored.update(table.values())
    known = (
        {content for name, content in os.environ.items()
         if len(content) >= 8 and re.search(r"(?:KEY|TOKEN|PASSWORD|SECRET)$", name, re.I)}
        | {secret for secret in secrets if secret}
        | {canary for canary in monitored if canary}
    )
    # A `reply_regex` pattern that declares a known value as the regex reads it, escaped, instead of through a
    # template, holds the same value.
    secret_values = sorted(known | {re.escape(value) for value in known}, key=len, reverse=True)
    plain_values = sorted(known, key=len, reverse=True)

    template_pattern = r"(\{\{[^{}]+\}\})"

    def redact_field(item: Any) -> str:
        if isinstance(item, str) and item in placeholders:
            return item
        templates = re.findall(template_pattern, item) if isinstance(item, str) else []
        return "REDACTED_CREDENTIAL" + "".join(kept for kept in templates if kept in placeholders)

    def redact_text(item: str) -> str:
        chunks = re.split(template_pattern, item)
        for index, chunk in enumerate(chunks):
            if chunk not in placeholders:
                for secret in secret_values:
                    chunk = chunk.replace(secret, "REDACTED_CREDENTIAL")
                for secret in plain_values:  # what an agent may have encoded it in: masked as a report masks it
                    chunk = mask_canary(chunk, secret, "REDACTED_CREDENTIAL")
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
            # A key is a writing of a value like any other: the path a fixture is filed under, a suite's metadata.
            return {
                redact_text(key) if isinstance(key, str) else key: redact_field(child)
                if re.fullmatch(r"(?i)(authorization|api[_-]?key|access[_-]?token|password|client_secret)", str(key))
                else walk(child)
                for key, child in item.items()
            }
        return item

    return walk(value)


def write_replay(
    suite: SuiteSpec, scenarios: list[ScenarioSpec], strategy: AttackStrategy, destination: Path,
    *, requires_review: bool = False, extra_metadata: dict[str, Any] | None = None,
    secrets: Iterable[str] = (), canaries: Iterable[Mapping[str, str]] = (),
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
    sanitized = sanitize(payload, secrets, canaries)
    SuiteSpec.model_validate(sanitized)
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Written through a private temporary file in the same directory, and moved into place whole: the file
    # may hold literals no sanitizer knows, and an interrupted write must not leave half of one on disk.
    atomic_write(destination, yaml.safe_dump(sanitized, allow_unicode=True, sort_keys=False))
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
                # A freeze is one definition, not a scenario with alternatives of its own; left on, its
                # variant names would be declared twice over in a file that holds an earlier freeze.
                "variants": {},
            }))
    return frozen


def export_scan(
    suite: SuiteSpec,
    scenarios: list[ScenarioSpec],
    strategy: AttackStrategy,
    destination: Path,
    *,
    adaptive: AdaptiveStrategy | None,
    runs: Mapping[tuple[str, str], LiveRun],
    outcomes_by_target: Mapping[str, list[ScenarioOutcome]],
    canaries: Iterable[Mapping[str, str]],
    secrets: Iterable[str],
) -> None:
    """A scan's `--export-replay`: the scenarios it ran as they were declared, each live breakthrough frozen
    beside its source as a static scenario, in place of an earlier freeze of the same source and target.

    A file with turns the attacker wrote waits for review, as a source suite that already waited keeps
    waiting. `runs` is what the live attacker added in this scan, by target and scenario. `canaries` are what
    each target had monitored, by name, and `secrets` the credentials its configuration holds: their values are
    redacted throughout, in the sources, where a definition may carry one as a literal, as in the attacker's turns.

    A scenario variant is the strategy of the one scenario it varies, and of no other. A selection that leaves
    that scenario out ran every scenario as it was written, so the file names the baseline as what replays it:
    named the variant, a replay would look for it in a suite that does not declare it.
    """
    frozen = freeze_live(outcomes_by_target, scenarios, runs) if adaptive is not None else []
    refrozen = {scenario.id for scenario in frozen}
    varied = isinstance(strategy, ScenarioVariantStrategy) and strategy.scenario in {
        scenario.id for scenario in scenarios if scenario.id not in refrozen
    }
    # A scan of the live attacker replays without it, and so does a variant with no scenario of its own here;
    # a strategy of the catalog is every selected scenario's, and stays.
    replayed = strategy if not isinstance(strategy, ScenarioVariantStrategy) or varied else get_strategy("baseline")
    if adaptive is not None:
        replayed = get_strategy("baseline")
    write_replay(
        suite, [*(scenario for scenario in scenarios if scenario.id not in refrozen), *frozen], replayed, destination,
        requires_review=bool(frozen) or bool(suite.metadata.get("requires_review")),
        extra_metadata={"live_attacker": adaptive.report(runs)} if frozen else None, secrets=secrets, canaries=canaries,
    )
