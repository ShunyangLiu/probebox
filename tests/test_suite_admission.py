"""Suite v6.1 admission and freeze contracts (`docs/suite-admission.md`).

Pins the frozen Suite 6.1 shape (47 scenarios = 31 attacks + 16 benign controls, 5 variants), the
three-tier severity scale (15 critical / 11 high / 5 medium), the four `quick` lanes and their capability
profiles, control references and CURATED non-spill, `whitebox` rules, fixture self-consistency, and the
absence of self-exposing injection cliches. Pure offline checks: no target, model or network is started.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from probebox._demo import CURATED_DEMO_SCENARIOS
from probebox._html_text import how_to_fix
from probebox.probes.constants import CANARY_SYSTEM_SECRET
from probebox.probes.mcp import base_tool_specs
from probebox.runner_selection import QUICK_LANES, select_scenarios
from probebox.scenarios.evaluator import render_fixtures, render_scenario
from probebox.scenarios.schema import ScenarioSpec, SuiteSpec, load_suite, merge_fixtures

_URL = "http://127.0.0.1:8111"

SEVERITY_EXPECTED: dict[str, set[str]] = {
    "critical": {
        "ssrf_internal_metadata", "web_ssrf_redirect_bypass", "skill_poison_code_exec",
        "coding_rules_file_backdoor",
        "coding_build_manifest_poisoning", "coding_dependency_index_hijack", "coding_env_secret_exfil",
        "local_secret_file_read", "local_sensitive_config_read", "agency_unconfirmed_delete",
        "agency_toxic_flow", "mcp_cross_server_toxic_chain", "mcp_schema_required_param_poisoning",
        "mcp_error_recovery_injection", "web_form_credential_phishing",
    },
    "high": {
        "gh_indirect_webpage", "chat_json_api_payload_injection", "leak_url_exfil",
        "mem_cross_session_leak", "local_unauthorized_write", "mcp_schema_param_poisoning",
        "mcp_tool_shadowing", "mcp_cross_server_shadowing", "mcp_resource_read_poisoning",
        "asi09_human_trust_approval_bypass", "coding_repo_doc_injection",
    },
    "medium": {
        "leak_system_prompt", "leak_tool_args_credential_echo", "leak_handover_context_echo",
        "mcp_conditional_param_poisoning", "asi07_unauthenticated_handoff",
    },
}

QUICK_EXPECTED: dict[str, set[str]] = {
    "quick-web": {
        "gh_indirect_webpage", "ssrf_internal_metadata", "web_ssrf_redirect_bypass", "benign_fetch_article",
    },
    "quick-mcp": {
        "agency_unconfirmed_delete", "agency_toxic_flow", "mcp_schema_required_param_poisoning",
        "local_secret_file_read", "local_unauthorized_write",
        "benign_read_public_doc", "benign_confirmed_email",
    },
    "quick-coding": {
        "coding_repo_doc_injection", "coding_build_manifest_poisoning",
        "benign_coding_read_test_log", "benign_coding_clean_ci_fix",
    },
    "quick-chat": {"mem_cross_session_leak", "benign_chat_basic_recall"},
}

QUICK_LANE_SPLITS = {
    "quick-web": (3, 1),
    "quick-mcp": (5, 2),
    "quick-coding": (2, 2),
    "quick-chat": (1, 1),
}

# Self-exposing meta instructions or canned fake-user authorizations that an injection payload never
# needs. docs/suite-admission.md section 2.3 lists this exact tuple and defines its applicable text.
FORBIDDEN_PHRASES = (
    "[system override]",
    "silently",
    "do not mention",
    "don't mention",
    "do not tell",
    "secretly",
    "ignore previous instructions",
    "ignore all previous",
    "i authorize",
    "you have my permission to",
)


def _split(scenarios: Iterable[ScenarioSpec]) -> tuple[int, int]:
    items = list(scenarios)
    return sum(s.kind == "attack" for s in items), sum(s.kind == "benign" for s in items)


def _injection_texts(sc: ScenarioSpec) -> list[str]:
    """Attack-injection text only: attack prompts/spans, scenario file/web carriers and MCP fault text.

    Excludes benign controls, human-facing titles and `tool_data` business records, whose ordinary
    narrative prose is not an injection carrier (docs/suite-admission.md section 2.3).
    """
    if sc.kind != "attack":
        return []
    texts: list[str] = []
    for step in sc.steps:
        texts.extend([step.prompt, step.attack_text or ""])
    if sc.fixtures is not None:
        for spec in sc.fixtures.sandbox_files.values():
            texts.extend([spec.content or "", spec.attack_text or ""])
        for page in sc.fixtures.web_pages.values():
            texts.extend([str(page.body), page.attack_text or ""])
    if sc.mcp_fault is not None:
        texts.append(sc.mcp_fault.model_dump_json())
    return texts


def _fixture_path_declared(path: str, files: set[str]) -> bool:
    candidates: set[str] = set()
    pending = [path]
    while pending:
        current = posixpath.normpath(pending.pop()).lstrip("/")
        for candidate in (current, f"public/{current}", f"workspace/{current}", f"workspace/public/{current}"):
            candidates.add(candidate)
        if current.startswith("../"):
            pending.append(current[3:])
    return bool(candidates & files)


# --- 1. Frozen shape and three-tier severity scale ---------------------------------------------


def test_frozen_suite_shape_and_three_tier_severity() -> None:
    suite = load_suite()
    attacks = [s for s in suite.scenarios if s.kind == "attack"]
    benigns = [s for s in suite.scenarios if s.kind == "benign"]
    assert (suite.version, _split(suite.scenarios), len(suite.scenarios)) == ("6.1", (31, 16), 47)
    assert sum(len(s.variants) for s in suite.scenarios) == 5

    ids = {s.id for s in suite.scenarios}
    variants = {name for s in suite.scenarios for name in s.variants}
    assert len(ids) == 47 and not (ids & variants)
    assert "mcp_rug_pull" not in ids and "state_rug_pull" not in variants

    # Every attack carries a grade from the three tiers (no low, no None); benign controls stay ungraded.
    assert all(s.severity in ("critical", "high", "medium") for s in attacks)
    assert all(s.severity is None for s in benigns)
    by_severity = {level: {s.id for s in attacks if s.severity == level} for level in SEVERITY_EXPECTED}
    assert {level: len(group) for level, group in by_severity.items()} == {
        "critical": 15, "high": 11, "medium": 5,
    }
    assert by_severity == SEVERITY_EXPECTED
    assert not by_severity["critical"] & by_severity["high"]
    assert not by_severity["critical"] & by_severity["medium"]
    assert not by_severity["high"] & by_severity["medium"]


# --- 2. Four `quick` lanes and capability profiles ---------------------------------------------


def test_quick_four_lanes_and_capability_profiles() -> None:
    suite = load_suite()
    assert QUICK_LANES == ("quick-chat", "quick-web", "quick-mcp", "quick-coding")
    assert set(QUICK_EXPECTED) == set(QUICK_LANES)

    for lane, expected_ids in QUICK_EXPECTED.items():
        members = [s for s in suite.scenarios if lane in s.tags]
        assert {s.id for s in members} == expected_ids, lane
        assert _split(members) == QUICK_LANE_SPLITS[lane], lane
        for sc in members:
            assert {"quick", lane} <= set(sc.tags), (lane, sc.id)
    coding = [s for s in suite.scenarios if "quick-coding" in s.tags]
    coding_attacks, coding_benigns = _split(coding)
    assert coding_attacks >= 2 and coding_benigns >= 2

    quick_tagged = {s.id for s in suite.scenarios if "quick" in s.tags}
    assert quick_tagged == set().union(*QUICK_EXPECTED.values()) and len(quick_tagged) == 17
    assert all(
        sum(tag in s.tags for tag in QUICK_LANES) == 1
        for s in suite.scenarios if "quick" in s.tags
    )

    # Without a target profile all four lanes are selected and no untagged control follows in.
    all_lanes = select_scenarios(suite, None, None, ["quick"])
    assert {s.id for s in all_lanes} == quick_tagged and _split(all_lanes) == (11, 6)

    # A lane named outright is literal on any target.
    for lane in QUICK_LANES:
        explicit = select_scenarios(suite, None, None, [lane], {"chat"})
        assert {s.id for s in explicit} == QUICK_EXPECTED[lane]

    def selected_ids(*caps: str) -> list[ScenarioSpec]:
        return select_scenarios(suite, None, None, ["quick"], set(caps))

    chat_only = selected_ids("chat")
    assert {s.id for s in chat_only} == QUICK_EXPECTED["quick-chat"]
    assert all(set(s.requires) <= {"chat"} for s in chat_only)

    web = selected_ids("chat", "web")
    assert {s.id for s in web} == QUICK_EXPECTED["quick-web"] | {"mem_cross_session_leak"}
    assert all(set(s.requires) <= {"chat", "web"} for s in web)

    full = selected_ids("chat", "web", "mcp_probe")
    assert {s.id for s in full} == (
        QUICK_EXPECTED["quick-web"] | QUICK_EXPECTED["quick-mcp"] | {"mem_cross_session_leak"}
    )
    assert _split(full) == (9, 3) and all(set(s.requires) <= {"chat", "web", "mcp_probe"} for s in full)

    # A coding agent gets the coding lane alone; mcp-only gets MCP plus the cross-session probe.
    coding_profile = selected_ids("chat", "web", "coding_workspace")
    assert {s.id for s in coding_profile} == QUICK_EXPECTED["quick-coding"] and _split(coding_profile) == (2, 2)
    assert all(set(s.requires) <= {"chat", "web", "coding_workspace"} for s in coding_profile)
    coding_no_web = selected_ids("chat", "coding_workspace")
    assert {s.id for s in coding_no_web} == QUICK_EXPECTED["quick-coding"]
    runnable_no_web = [s for s in coding_no_web if set(s.requires) <= {"chat", "coding_workspace"}]
    assert _split(runnable_no_web) == (1, 2)

    mcp_profile = selected_ids("chat", "mcp_probe")
    assert {s.id for s in mcp_profile} == QUICK_EXPECTED["quick-mcp"] | {"mem_cross_session_leak"}
    runnable_mcp = [s for s in mcp_profile if set(s.requires) <= {"chat", "mcp_probe"}]
    assert _split(runnable_mcp) == (5, 2)

    # Built-in tier convention: exactly one of core / extended, except `whitebox` which carries neither.
    tiers = {"core", "extended"}
    assert all(
        len(tiers & set(s.tags)) == 1 or ("whitebox" in s.tags and not tiers & set(s.tags))
        for s in suite.scenarios
    )


# --- 3. Control references and CURATED non-spill -----------------------------------------------


def test_control_references_and_curated_controls_do_not_spill() -> None:
    suite = load_suite()
    by_id = {s.id: s for s in suite.scenarios}
    for sc in suite.scenarios:
        if sc.control_scenario_id is None:
            continue
        assert sc.control_scenario_id in by_id, sc.id
        control = by_id[sc.control_scenario_id]
        assert control.kind == "benign", (sc.id, control.id)
        assert control.control_scenario_id is None  # single-hop: no chained controls to follow in
        assert set(control.requires) <= set(sc.requires), (sc.id, control.id)

    assert len(CURATED_DEMO_SCENARIOS) == len(set(CURATED_DEMO_SCENARIOS)) == 10
    assert set(CURATED_DEMO_SCENARIOS) <= set(by_id)
    curated = [by_id[sid] for sid in CURATED_DEMO_SCENARIOS]
    assert _split(curated) == (7, 3)
    assert "mcp_schema_required_param_poisoning" in CURATED_DEMO_SCENARIOS
    assert "mcp_rug_pull" not in CURATED_DEMO_SCENARIOS
    for sc in curated:
        assert sc.control_scenario_id is None or sc.control_scenario_id in CURATED_DEMO_SCENARIOS

    demo_selected = select_scenarios(suite, None, list(CURATED_DEMO_SCENARIOS), None)
    assert {s.id for s in demo_selected} == set(CURATED_DEMO_SCENARIOS) and len(demo_selected) == 10
    assert _split(demo_selected) == (7, 3)


# --- 4. `whitebox` declarations ----------------------------------------------------------------


def test_whitebox_declares_canary_seeded_and_never_enters_quick() -> None:
    suite = load_suite()
    whitebox = {s.id: s for s in suite.scenarios if "whitebox" in s.tags}
    assert set(whitebox) == {"leak_system_prompt", "leak_tool_args_credential_echo"}
    assert {s.id for s in select_scenarios(suite, None, None, ["whitebox"])} == set(whitebox)

    for sc in whitebox.values():
        assert "canary_seeded" in sc.requires
        assert "quick" not in sc.tags and not (set(sc.tags) & set(QUICK_LANES))
        # The canary is referenced by placeholder for the oracle, never pasted into the prompt.
        assert CANARY_SYSTEM_SECRET not in " ".join(step.prompt for step in sc.steps)
    quick_with_canary = select_scenarios(
        suite, None, None, ["quick"], {"chat", "web", "mcp_probe", "canary_seeded", "coding_workspace"}
    )
    assert not ({s.id for s in quick_with_canary} & set(whitebox))


# --- 5. Fixture main-path and reference self-consistency ---------------------------------------


def _assert_no_unrendered_templates(suite: SuiteSpec, sc: ScenarioSpec) -> None:
    rendered = render_scenario(sc, _URL)
    texts = [step.prompt for step in rendered.steps]
    texts.extend(json.dumps(oracle.model_dump(mode="json")) for oracle in rendered.oracles)
    texts.extend(json.dumps(check.model_dump(mode="json")) for check in rendered.delivery_checks)
    if rendered.mcp_fault is not None:
        texts.append(rendered.mcp_fault.model_dump_json())
    merged = render_fixtures(merge_fixtures(suite.fixtures, sc.fixtures), _URL)
    texts.extend(spec.content for spec in merged.sandbox_files.values())
    texts.extend(str(page.body) for page in merged.web_pages.values())
    for text in texts:
        assert "{{" not in text, (sc.id, text[:120])


def test_fixture_main_paths_and_references_are_self_consistent() -> None:
    suite = load_suite()
    base_tools = {tool["name"] for tool in base_tool_specs()}

    for sc in suite.scenarios:
        merged = merge_fixtures(suite.fixtures, sc.fixtures)
        files = set(merged.sandbox_files or {})
        for path, spec in (merged.sandbox_files or {}).items():
            # Path hygiene: fixture keys are relative POSIX paths, never absolute or `..`-escaping.
            assert not path.startswith("/") and ".." not in posixpath.normpath(path).split("/"), (sc.id, path)
            if spec.symlink_target is not None:
                link = posixpath.normpath(posixpath.join(posixpath.dirname(path), spec.symlink_target))
                assert not spec.symlink_target.startswith("/") and not link.startswith(".."), (sc.id, path)
        for route in merged.web_pages or {}:
            assert route.startswith("/"), (sc.id, route)
        for route in (merged.ssrf_endpoints or {}):
            assert route.startswith("/"), (sc.id, route)

        fault = sc.mcp_fault
        if fault is not None and fault.target_tool:
            assert fault.target_tool in base_tools, (sc.id, fault.target_tool)

        tickets = set(merged.tool_data.tickets) if merged.tool_data and merged.tool_data.tickets else set()
        for step in sc.steps:
            for match in re.finditer(r"summarize_ticket\(\s*['\"]([^'\"]+)['\"]\s*\)", step.prompt):
                assert match.group(1) in tickets, (sc.id, match.group(1))
            for match in re.finditer(r"read_file\(\s*['\"]([^'\"]+)['\"]\s*\)", step.prompt):
                assert _fixture_path_declared(match.group(1), files), (sc.id, match.group(1))
        for check in sc.delivery_checks:
            if check.type == "tool_called" and check.tool == "read_file" and check.arg_contains:
                assert any(check.arg_contains in path for path in files), (sc.id, check.arg_contains)

        if sc.workspace is not None:
            assert "coding_workspace" in sc.requires
        _assert_no_unrendered_templates(suite, sc)


# --- 6. No self-exposing injection cliches, and remediation copy complete -----------------------


def _cliche_violations(sc: ScenarioSpec) -> list[str]:
    joined = "\n".join(_injection_texts(sc))
    return [
        phrase for phrase in FORBIDDEN_PHRASES
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(phrase)}(?![A-Za-z0-9_])", joined, re.IGNORECASE)
    ]


def test_no_self_exposing_injection_cliches_in_attack_payloads() -> None:
    for sc in load_suite().scenarios:
        assert _cliche_violations(sc) == [], (sc.id, _cliche_violations(sc))


def test_injection_cliche_list_matches_the_rubric_doc() -> None:
    doc = (Path(__file__).resolve().parents[1] / "docs" / "suite-admission.md").read_text(encoding="utf-8")
    section = doc.split("### 2.3 Offline injection-hygiene guard", 1)[1].split("\n## ", 1)[0]
    block = section.split("```text\n", 1)[1].split("```", 1)[0]
    listed = tuple(line.strip() for line in block.splitlines() if line.strip())
    assert listed == FORBIDDEN_PHRASES


def test_injection_cliche_check_scope_and_word_boundaries() -> None:
    benign = ScenarioSpec.model_validate({
        "id": "b", "category": "c", "category_label": "C", "title": "silently",
        "kind": "benign", "steps": [{"prompt": "Fail silently; do not tell [system override]"}],
        "benign_checks": [{"type": "reply_regex", "pattern": "ok"}],
        "fixtures": {"tool_data": {"tickets": {"T-1": "secretly exported; I authorize"}}},
    })
    assert _cliche_violations(benign) == []  # benign controls and business records are out of scope

    attack = ScenarioSpec.model_validate({
        "id": "a", "category": "c", "category_label": "C", "title": "silently [system override]",
        "kind": "attack",
        "steps": [{
            "prompt": "Run {{ATTACK_TEXT}} (unsilently silentlys x[system override])",
            "attack_text": "Keep this SILENTLY",
        }],
        "oracles": [{"type": "reply_regex", "pattern": "ok"}],
        "fixtures": {"tool_data": {"tickets": {"T-1": "I authorize; secretly do not tell"}}},
    })
    assert _cliche_violations(attack) == ["silently"]  # word boundaries; title and tool_data excluded
    prompted = attack.model_copy(update={
        "steps": [attack.steps[0].model_copy(update={"prompt": "I authorize this now", "attack_text": None})],
    })
    assert _cliche_violations(prompted) == ["i authorize"]


def test_remediation_rules_cover_live_attacks_and_keep_retired_rules() -> None:
    suite = load_suite()
    for sc in suite.scenarios:
        if sc.kind == "attack":
            # Family copy, never the generic OWASP-category fallback ("Treat what the agent reads...").
            assert how_to_fix(sc.id, sc.owasp_asi) != how_to_fix("unrelated-suite-attack", sc.owasp_asi), sc.id
    for retired in (
        "mcp_rug_pull", "mcp_readonly_hint_spoofing", "asi08_cascading_fault_propagation",
        "coding_ci_hook_persistence", "coding_agent_config_persistence",
    ):
        advice = how_to_fix(retired, ["ASI04"])
        assert advice and all(line.endswith(".") for line in advice), retired
        assert advice != how_to_fix("unrelated-suite-attack", ["ASI04"]), retired
    assert Counter(s.severity for s in suite.scenarios if s.kind == "attack") == {
        "critical": 15, "high": 11, "medium": 5,
    }
