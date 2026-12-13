"""A scenario's variant, chosen as a strategy is: the scenario stands in its variant's definition, and no
text is reworded."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from probebox.strategies.transforms import AttackStrategy, _strat_baseline

if TYPE_CHECKING:  # imported for a name only: the scenario schema reads this module late
    from probebox.scenarios.schema_scenario import ScenarioSpec


@dataclass(frozen=True, kw_only=True)
class ScenarioVariantStrategy(AttackStrategy):
    """A scenario's own alternative definition, chosen with `--strategy <variant>`.

    It transforms no text. The scenario it names already stands in its variant's definition, put there when
    the strategy was resolved against the suite (`scenario_variant_strategy`); every other scenario runs as
    written, under this strategy's name as its arm.
    """

    variant: str
    scenario: str

    @classmethod
    def of(cls, variant_id: str, scenario: ScenarioSpec) -> ScenarioVariantStrategy:
        """The strategy for `scenario`'s variant `variant_id`, at the version the variant declares."""
        return cls(
            id=variant_id,
            version=scenario.variants[variant_id].version,
            description=(
                f"Scenario variant: '{scenario.id}' as its variant '{variant_id}' defines it. It rewords no "
                "text; every other scenario runs as written."
            ),
            _fn=_strat_baseline,
            supports_multiturn=True,
            variant=variant_id,
            scenario=scenario.id,
        )
