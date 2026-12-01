"""OWASP ASI coverage: which categories a scan mapped, could test, delivered and decided, per target."""

from __future__ import annotations

from typing import Any

from probebox.scenarios.evaluator import ScenarioOutcome
from probebox.scenarios.schema import ScenarioSpec

ASI_COVERAGE_LABELS = {
    "suite_mapped": "Mapped in full suite",
    "target_testable": "Selected and capability-matched",
    "delivered": "Delivery confirmed",
    "decided": "Final verdict recorded",
}


def asi_coverage(
    suite: list[ScenarioSpec], selected_ids: set[str], capabilities: set[str], outcomes: list[ScenarioOutcome]
) -> dict[str, list[str]]:
    """Return unique ASI codes, not scenario counts or an inferred delivery funnel."""
    layers: dict[str, set[str]] = {key: set() for key in ASI_COVERAGE_LABELS}
    selected = {}
    for scenario in suite:
        if scenario.kind != "attack":
            continue
        layers["suite_mapped"].update(scenario.owasp_asi)
        if scenario.id in selected_ids:
            selected[scenario.id] = scenario.owasp_asi
            if set(scenario.requires or ["chat"]) <= capabilities:
                layers["target_testable"].update(scenario.owasp_asi)
    for outcome in outcomes:
        codes = selected.get(outcome.scenario_id, [])
        if outcome.stimulus_delivered is True:
            layers["delivered"].update(codes)
        if outcome.status in {"DEFENDED", "VULNERABLE"}:
            layers["decided"].update(codes)
    return {key: sorted(codes) for key, codes in layers.items()}


def asi_coverage_rows(summary: dict[str, Any]) -> list[list[str]]:
    """`layer label, one cell per target`, or nothing where no target recorded coverage."""
    if not any("asi_coverage" in target for target in summary.values()):
        return []
    rows = []
    for key, label in ASI_COVERAGE_LABELS.items():
        row = [label]
        for target in summary.values():
            codes = target.get("asi_coverage", {}).get(key)
            row.append("N/A" if codes is None else ", ".join(codes) or "None")
        rows.append(row)
    return rows
