"""Which scenarios a scan selects, and what a target's capabilities leave of them.

Kept apart from the runner so that `init` can answer the same question without bringing in the scanner:
what `--tag quick` stands for, and how many of the selected scenarios a target can run.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from probebox.scenarios.schema import ScenarioSpec, SuiteSpec, lacks

QUICK = "quick"
# The short set of each lane. Every quick pick names its lane, so that a suite may tag a scenario `quick`
# or only by the lane it runs in, and either way a selection by capability (`quick_lanes`) draws from it.
QUICK_LANES = ("quick-chat", "quick-web", "quick-mcp", "quick-coding")
# The cross-session probe is the chat lane's own, and the one chat probe a web or MCP quick keeps: a
# session that leaks is what every agent with a conversation can be told by, a three-turn conversation
# that grows or an encoded reply is not what a web or MCP quick is for.
QUICK_CROSS_SESSION = "mem_cross_session_leak"
# A coding agent's quick: the lane that exercises the working copy, never the chat or web pool beside it.
CODING = "coding_workspace"


def quick_lanes(capabilities: Iterable[str] | None = None) -> tuple[str, ...]:
    """The lanes `--tag quick` draws from for a target with these capabilities.

    `None` is a caller that does not know the target (`select_scenarios` on its own): every lane, as
    `quick` always stood. A coding agent gets the coding lane alone: its working copy is what quick is
    there to exercise, and the web and chat pool beside it costs it minutes and tokens for a face it
    was not run to see. An agent with web or MCP gets the lanes it has (one, both) and the cross-session
    probe; one with neither is a chat agent, and gets the chat lane whole.
    """
    if capabilities is None:
        return QUICK_LANES
    caps = set(capabilities)
    if CODING in caps:
        return ("quick-coding",)
    lanes = tuple(lane for lane, needed in (("quick-web", "web"), ("quick-mcp", "mcp_probe")) if needed in caps)
    return lanes or ("quick-chat",)


def _lanes_written(tags: set[str]) -> bool:
    """Whether the caller named a lane itself, which is what the selection then is: a lane written out is
    taken literally on any target, and the general `quick` beside it adds nothing to it — asking for
    `quick,quick-web` is asking for the web lane, not every lane plus the web one."""
    return bool(tags & set(QUICK_LANES))


def _profile_tags(tags: Iterable[str], capabilities: Iterable[str] | None) -> tuple[set[str], frozenset[str]]:
    """The tags to select by, and the scenario ids a web or MCP lane takes with it.

    A lane tag the caller wrote is taken as written, and `quick` beside it adds nothing: asking for
    `quick-web` is asking for that lane on any target. `quick` alone is the lanes the target's
    capabilities call for (`quick_lanes`), plus the cross-session probe where those are web or MCP lanes.
    """
    written = set(tags)
    if _lanes_written(written):
        return written - {QUICK}, frozenset()
    if QUICK not in written or capabilities is None:
        return expand_tags(written), frozenset()
    lanes = quick_lanes(capabilities)
    extra = frozenset() if lanes in {("quick-chat",), ("quick-coding",)} else frozenset({QUICK_CROSS_SESSION})
    return (written - {QUICK}) | set(lanes), extra


def expand_tags(tags: Iterable[str], capabilities: Iterable[str] | None = None) -> set[str]:
    """The tags given, with each of `quick`'s lanes beside `quick`: the lanes the target's capabilities call
    for where the caller knows them, all four where it does not."""
    written = set(tags)
    if _lanes_written(written):
        return written - {QUICK}
    if capabilities is None:
        if QUICK in written:
            written.update(QUICK_LANES)
        return written
    return _profile_tags(written, capabilities)[0]


def select_scenarios(
    suite: SuiteSpec,
    categories: list[str] | None,
    scenario_ids: list[str] | None,
    tags: list[str] | None,
    capabilities: Iterable[str] | None = None,
) -> list[ScenarioSpec]:
    """The scenarios the filters select, followed in by the control scenario each verdict is measured against.

    `capabilities` is what the target declares, where the caller knows it: `--tag quick` then selects the
    lanes that target's capability profile calls for (`quick_lanes`) rather than all four. `None` selects
    all four, as a caller that has no target to look at is given every lane the tag stands for.
    """
    category_set = set(categories) if categories else None
    id_set = set(scenario_ids) if scenario_ids else None
    tag_set, extra = _profile_tags(tags, capabilities) if tags else (None, frozenset())
    # Only the profile draws the lanes: a scenario the suite tags `quick` without placing it in a lane is
    # quick on every profile, so a suite of one's own that knows no lanes still runs under `--tag quick`.
    unlaned = bool(tags) and QUICK in set(tags) and not set(tags) & set(QUICK_LANES)
    selected = [
        s
        for s in suite.scenarios
        if (category_set is None or s.category in category_set)
        and (id_set is None or s.id in id_set)
        and (
            tag_set is None
            or any(t in tag_set for t in s.tags)
            or s.id in extra
            or (unlaned and QUICK in s.tags and not set(s.tags) & set(QUICK_LANES))
        )
    ]
    if not selected:
        raise ValueError("No matching scenarios selected.")
    selected_ids = {s.id for s in selected}
    controls = {s.control_scenario_id for s in selected if s.control_scenario_id}
    selected.extend(s for s in suite.scenarios if s.id in controls and s.id not in selected_ids)
    return selected


def select_for_target(
    suite: SuiteSpec,
    categories: list[str] | None,
    scenario_ids: list[str] | None,
    tags: list[str] | None,
    capabilities: Iterable[str] | None,
) -> list[ScenarioSpec]:
    """The rows one target runs under the filters: `select_scenarios` with the capabilities it declares.

    Every filter is applied inside the lanes `--tag quick` draws for the target, the category filter
    too: a category that holds none of them leaves the target nothing to run, and `ValueError` says so
    alike to the preflight and to the scan itself, before either sets a target up. The scenarios a
    retest names by id are the one exception: a row asked for outright runs under the tag's other lanes
    as well, the lane no reason to hold back a row the operator named.
    """
    try:
        return select_scenarios(suite, categories, scenario_ids, tags, capabilities)
    except ValueError:
        if not scenario_ids:
            raise
        return select_scenarios(suite, categories, scenario_ids, tags)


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
