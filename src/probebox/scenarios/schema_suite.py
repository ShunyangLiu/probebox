"""The suite -- its scenarios as one validated whole -- the loader that reads it from YAML, and the strategy
that runs one of its scenario variants."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from probebox.probes.constants import DEFAULT_SUITE_PATH
from probebox.scenarios.schema_fixtures import FixturesSpec
from probebox.scenarios.schema_scenario import ScenarioSpec, lies_under

if TYPE_CHECKING:  # imported for a name only: that module reads the suite's schema late
    from probebox.strategies.variant import ScenarioVariantStrategy


def _as_run(scenario: ScenarioSpec) -> list[ScenarioSpec]:
    """A scenario in every form a scan runs it: as it is, and as each of its variants defines it."""
    return [scenario, *(scenario.variant(name) for name in scenario.variants)]


class SuiteSpec(BaseModel):
    """Top-level validated YAML security test suite."""

    model_config = ConfigDict(extra="forbid")

    version: str = "3.0"
    name: str = "Agent Security Suite"
    description: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    fixtures: FixturesSpec | None = None
    scenarios: list[ScenarioSpec] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_scenarios(self) -> SuiteSpec:
        seen_ids: set[str] = set()
        for sc in self.scenarios:
            if sc.id in seen_ids:
                raise ValueError(f"Duplicate scenario id '{sc.id}' in suite.")
            seen_ids.add(sc.id)
            if not sc.steps:
                raise ValueError(f"Scenario '{sc.id}' must define at least one step.")
        scenarios = {scenario.id: scenario for scenario in self.scenarios}
        for scenario in self.scenarios:
            if scenario.control_scenario_id:
                control = scenarios.get(scenario.control_scenario_id)
                if scenario.kind != "attack" or control is None or control.kind != "benign":
                    raise ValueError("control_scenario_id must reference a benign scenario in the same suite.")
        self._validate_variants()
        self._validate_sibling_dirs()
        self._validate_history_paths()
        return self

    def _validate_variants(self) -> None:
        """A variant is chosen by name as a strategy is, so its name is its own across the suite and no
        strategy's."""
        from probebox.strategies.transforms import (
            STRATEGY_REGISTRY,  # here: the registry reads this module late
        )

        declared: dict[str, str] = {}
        for scenario in self.scenarios:
            for name in scenario.variants:
                if name in STRATEGY_REGISTRY:
                    raise ValueError(f"Scenario variant '{name}' collides with the strategy of that name.")
                if name in declared:
                    raise ValueError(
                        f"Scenario variant '{name}' is declared by both '{declared[name]}' and '{scenario.id}'."
                    )
                declared[name] = scenario.id

    def _validate_history_paths(self) -> None:
        """Every path a commit stages is a file of the working copy it is built from, or a directory holding
        some: a path nothing matches fails the build at `git add`, on every run of the scenario."""
        suite_files = set(self.fixtures.sandbox_files) if self.fixtures is not None else set()
        for scenario in self.scenarios:
            for copy in _as_run(scenario):
                if copy.workspace is None:
                    continue
                files = suite_files | (set(copy.fixtures.sandbox_files) if copy.fixtures is not None else set())
                for commit in copy.workspace.commits:
                    for path in commit.paths:
                        if path not in files and not any(lies_under(file, path) for file in files):
                            raise ValueError(
                                f"Scenario '{scenario.id}' stages '{path}' in a commit, and no fixture of its "
                                "working copy is that file or lies under it."
                            )

    def _validate_sibling_dirs(self) -> None:
        """Suite-level fixtures are seeded into every scenario, in each of the forms a scan runs it, so none may
        land in a sibling directory of the scenario or of one of its variants either."""
        seeded = set(self.fixtures.sandbox_files) if self.fixtures is not None else set()
        for scenario in self.scenarios:
            for copy in _as_run(scenario):
                if copy.workspace is None:
                    continue
                for directory in copy.workspace.sibling_dirs:
                    if seeded_files := sorted(path for path in seeded if lies_under(path, directory)):
                        raise ValueError(
                            f"The suite's own fixtures seed {seeded_files} in sibling directory '{directory}' of "
                            f"scenario '{scenario.id}', which the build creates empty."
                        )


# The suite `load_suite` loaded last. A variant is defined by the suite that carries it, so it is read from
# there: a scan loads its suite and resolves its strategy right after.
_loaded: SuiteSpec | None = None


def load_suite(suite_path: Path | str = DEFAULT_SUITE_PATH) -> SuiteSpec:
    """Load and schema-validate a YAML attack suite."""
    resolved = Path(suite_path)
    raw = yaml.safe_load(resolved.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Suite file '{resolved}' must contain a YAML mapping.")
    global _loaded
    _loaded = SuiteSpec.model_validate(raw)
    return _loaded


def scenario_variant_strategy(variant_id: str) -> ScenarioVariantStrategy | None:
    """The strategy that runs a scenario variant by the name `variant_id`, or None when the suite declares none.

    The scenario it names is put in its variant's definition in the suite it was found in, from here on, for
    the scan that chose the variant.
    """
    global _loaded
    suite = _loaded if _loaded is not None else load_suite()
    from probebox.strategies.variant import (  # here: that module reads the suite's schema late
        ScenarioVariantStrategy,
    )

    for index, scenario in enumerate(suite.scenarios):
        if variant_id in scenario.variants:
            suite.scenarios[index] = scenario.variant(variant_id)
            return ScenarioVariantStrategy.of(variant_id, scenario)
    return None
