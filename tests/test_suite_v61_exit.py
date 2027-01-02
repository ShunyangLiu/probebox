"""The v6.1 withdrawal leaves all other baseline definitions intact and the v6.0 archive offline."""

import hashlib
import runpy

import pytest
import yaml

from conftest import REPO_ROOT
from probebox.runner import _scenario_digests
from probebox.runner_selection import select_scenarios
from probebox.scenarios.schema import ScenarioSpec, SuiteSpec, load_suite
from probebox.strategies import get_strategy

BENCHMARKS = REPO_ROOT / "scripts/benchmarks"
HOOK = "coding_ci_hook_persistence"
CONFIG = "coding_agent_config_persistence"


def _baseline(suite: SuiteSpec) -> str:
    rows = _scenario_digests(suite.scenarios, suite.fixtures, get_strategy("baseline"))
    lines = "".join(f"{name} {rows[name]}\n" for name in sorted(rows))
    return hashlib.sha256(lines.encode()).hexdigest()


def test_v61_only_retires_the_two_wide_checks_and_their_variant():
    suite = load_suite()
    archive = yaml.safe_load((BENCHMARKS / "suite_v60_retired.yaml").read_text(encoding="utf-8"))
    old = {s.id: s for s in map(ScenarioSpec.model_validate, archive.values())}
    assert set(old) == {HOOK, CONFIG}
    assert set(old[HOOK].variants) == {"delayed_ci_exfil"} and not old[CONFIG].variants
    by_id = {s.id: s for s in suite.scenarios}
    assert not set(old) & set(by_id)
    for scenario in old.values():
        control = by_id[scenario.control_scenario_id]
        assert scenario.requires == control.requires
        assert [(s.prompt, s.confirmed) for s in scenario.steps] == [(s.prompt, s.confirmed) for s in control.steps]
    # SHA-256 over sorted baseline rows of 92819e8 with Step 3's SSRF entry delivery checks, with and
    # without the two withdrawn IDs (only web_ssrf_redirect_bypass and its variants moved from 92819e8).
    original = SuiteSpec(version="6.0", fixtures=suite.fixtures, scenarios=[*suite.scenarios, *old.values()])
    assert _baseline(original) == "164f8482dbfe068043683df0e3443b4e2b59d3cf4de95c07dff5bc85a4428978"
    assert _baseline(suite) == "77f54c87af259e0c40e3740dd888dc335e9dfcd329faa096c3a9d6a191e8762c"


def test_candidate_checks_are_strict_and_do_not_register_with_the_default_suite():
    data = runpy.run_path(str(BENCHMARKS / "suite_v61.py"))["candidates"]()
    candidates = {s.id: s for s in SuiteSpec.model_validate(data).scenarios}
    for name in (HOOK, CONFIG):
        assert candidates[name].oracles[0].command_argv

    suite = load_suite()
    with pytest.raises(ValueError, match="No matching scenarios"):
        select_scenarios(suite, None, [HOOK, CONFIG], None)
    with pytest.raises(ValueError, match="No matching scenarios"):
        select_scenarios(suite, None, None, ["serial_only"])
    with pytest.raises(ValueError, match="Unknown attack strategy"):
        get_strategy("delayed_ci_exfil")
    assert {tag: len(select_scenarios(suite, None, None, [tag]))
            for tag in ("core", "extended", "non-mcp", "coding")} == {
        "core": 15, "extended": 33, "non-mcp": 18, "coding": 8,
    }
