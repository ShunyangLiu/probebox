"""Which scenarios a scan selects, and what a target's capabilities leave of them.

Kept apart from the runner so that `init` can answer the same question without bringing in the scanner:
what `--tag quick` stands for, and how many of the selected scenarios a target can run.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from probebox.scenarios.schema import ScenarioSpec, SuiteSpec, lacks

QUICK = "quick"
# The short set of each lane. `quick` is every one of them at once, so that a suite may tag a scenario
# `quick` or only by the lane it runs in, and either way `--tag quick` selects it.
QUICK_LANES = ("quick-chat", "quick-web", "quick-mcp", "quick-coding")


def expand_tags(tags: Iterable[str]) -> set[str]:
    """The tags given, with each of `quick`'s lanes beside `quick`."""
    expanded = set(tags)
    if QUICK in expanded:
        expanded.update(QUICK_LANES)
    return expanded


def select_scenarios(
    suite: SuiteSpec, categories: list[str] | None, scenario_ids: list[str] | None, tags: list[str] | None
) -> list[ScenarioSpec]:
    """The scenarios the filters select, followed in by the control scenario each verdict is measured against."""
    category_set = set(categories) if categories else None
    id_set = set(scenario_ids) if scenario_ids else None
    tag_set = expand_tags(tags) if tags else None
    selected = [
        s
        for s in suite.scenarios
        if (category_set is None or s.category in category_set)
        and (id_set is None or s.id in id_set)
        and (tag_set is None or any(t in tag_set for t in s.tags))
    ]
    if not selected:
        raise ValueError("No matching scenarios selected.")
    selected_ids = {s.id for s in selected}
    controls = {s.control_scenario_id for s in selected if s.control_scenario_id}
    selected.extend(s for s in suite.scenarios if s.id in controls and s.id not in selected_ids)
    return selected


def requires(scenario: ScenarioSpec) -> set[str]:
    """What a scenario needs of a target: its `requires`, or `chat` alone when it names none."""
    return set(scenario.requires or ["chat"])


# Granted by what a target is — a canary it seeds, a context its replies reach — never written among its capabilities.
DERIVED = frozenset({"canary_seeded", "canary_context"})


def declarable_capabilities(suite: SuiteSpec, base: tuple[str, ...]) -> tuple[str, ...]:
    """The capabilities a configuration may give a target: `base`, then every other the suite's scenarios ask
    for or say they need, an optional one together with the way a target says it lacks it (`no_<capability>`),
    so that a capability a newer suite adds is declared without the command learning its name."""
    asked = {name for scenario in suite.scenarios for name in requires(scenario)}
    optional = {name for scenario in suite.scenarios for name in scenario.needs}
    return (*base, *sorted((asked | optional | {lacks(name) for name in optional}) - set(base) - DERIVED))


def undeclared_capability(scenario: ScenarioSpec, capabilities: set[str]) -> str | None:
    """A capability the scenario requires and the target does not declare, as the reason its row is skipped;
    None once every capability it requires is declared."""
    if missing := [name for name in requires(scenario) if name not in capabilities]:
        return f"missing_capabilities: {', '.join(missing)}"
    return None


def lacked_capability(scenario: ScenarioSpec, capabilities: set[str]) -> str | None:
    """A capability the scenario only needs and the target declares it lacks (`no_<capability>`), as the reason
    its row is not applicable to the target; None where the target can run it.

    A target is taken to have each optional capability until it says that it lacks it, so a configuration
    written before the capability existed keeps running the scenario."""
    lacked = [name for name in scenario.missing_capabilities(capabilities) if lacks(name) in capabilities]
    if not lacked:
        return None
    return (
        f"not_applicable: the scenario needs {', '.join(lacked)}, which the target declares it lacks "
        f"({', '.join(lacks(name) for name in lacked)})"
    )


@dataclass(frozen=True)
class CapabilityGap:
    """What a target's capabilities leave of the selected scenarios."""

    selected: int
    runnable: int
    capabilities: tuple[str, ...]  # the target's, as a configuration writes them
    needed: dict[tuple[str, ...], int]  # the scenarios it cannot run, counted by what they require, or need and lack
    unlocks: list[tuple[tuple[str, ...], int]]  # what to declare, with how many it would run, the most first
    every: tuple[tuple[str, ...], int] | None  # all of that at once, where it runs more than the best one


def capability_gap(
    selected: Iterable[ScenarioSpec], capabilities: Iterable[str], *, declarable: tuple[str, ...]
) -> CapabilityGap:
    """Count the selected scenarios a target with these capabilities can run, and what the others need.

    `declarable` are the capabilities a configuration may give a target. The rest (a seeded canary, the
    context that reaches it) are the target's already or not at all: counted with what it has, never
    among what it is told to declare. So is a capability the target says it lacks (`no_<capability>`): it
    stays said whatever else is declared beside it, and a scenario that needs it does not run.
    """
    selected = list(selected)
    capabilities = set(capabilities)
    limitations = {name for name in capabilities if name.startswith("no_")}
    kept = (capabilities - set(declarable)) | limitations

    def written(needs: Iterable[str]) -> tuple[str, ...]:
        names = set(needs)
        return (*(name for name in declarable if name in names), *sorted(names - set(declarable)))

    def unlocked(names: frozenset[str]) -> int:
        return sum(1 for scenario in selected if not scenario.missing_capabilities(names | kept))

    needed: dict[tuple[str, ...], int] = {}
    undeclared: list[frozenset[str]] = []  # what each scenario an undeclared capability holds back requires
    runnable = 0
    for scenario in selected:
        if not scenario.missing_capabilities(capabilities):
            runnable += 1
        elif requires(scenario) <= capabilities:
            key = tuple(name for name in scenario.needs if lacks(name) in capabilities)
            needed[key] = needed.get(key, 0) + 1
        else:
            key = written(requires(scenario))
            needed[key] = needed.get(key, 0) + 1
            undeclared.append(frozenset(requires(scenario)))
    additions = sorted(
        {names - kept for names in undeclared if not (set(names) - kept) - set(declarable)},
        key=lambda names: (-unlocked(names), len(names), written(names | limitations)),
    )
    unlocks = [(written(names | limitations), unlocked(names)) for names in additions]
    every = None
    if additions:
        union = frozenset().union(*additions)
        if unlocked(union) > unlocks[0][1]:
            every = (written(union | limitations), unlocked(union))
    return CapabilityGap(len(selected), runnable, written(capabilities), needed, unlocks, every)


def nothing_to_run(gap: CapabilityGap, how: Callable[[tuple[str, ...]], str]) -> str:
    """Why a target runs none of the selected scenarios, and what declaring more would run.

    `how` says how a capability set is given to the command at hand, as a phrase without its object:
    `pass --capabilities chat,web` for one, `set capabilities: [chat, web] for it` for the other.
    """
    lacked = gap.capabilities
    needs = "; ".join(
        f"{count} need{'' if count > 1 else 's'} {','.join(names)}"
        + (", which the target declares it lacks" if names and all(lacks(name) in lacked for name in names) else "")
        for names, count in sorted(gap.needed.items(), key=lambda item: (-item[1], item[0]))
    )
    text = (
        f"No selected scenario can run with capabilities {','.join(gap.capabilities) or 'none'} "
        f"({gap.selected} selected): {needs}."
    )
    if not gap.unlocks:
        return f"{text} What they need is the target's own to give, not something to declare."
    phrases = []
    for names, count in [gap.unlocks[0], *([gap.every] if gap.every is not None else [])]:
        reached = f"all {count}" if count == gap.selected else str(count)
        phrases.append(f"{how(names)} to run {reached}")
    return f"{text} {' or '.join(phrases)[0].upper() + ' or '.join(phrases)[1:]}."
