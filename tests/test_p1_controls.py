"""Quick cost, matched benign tasks and the limits of the recorded evidence."""

from pathlib import Path

import pytest

from probebox._html_data import scenario_rows
from probebox.probes.constants import CANARY_SESSION_A
from probebox.probes.sandbox import SandboxEnv
from probebox.reporting import build_report
from probebox.runner_selection import lacked_capability, select_for_target, undeclared_capability
from probebox.scenarios.evaluator import evaluate_scenario, redact_monitored_secrets, render_scenario
from probebox.scenarios.evaluator_render import canary_values
from probebox.scenarios.schema import load_suite
from probebox.targets.base import TargetResponse


@pytest.mark.parametrize(("extra", "attacks", "benign", "turns", "skip"), [
    ("", 1, 1, 4, None),
    ("web", 4, 1, 6, None),
    ("mcp_probe", 5, 2, 10, "mcp_schema_required_param_poisoning"),
    ("web mcp_probe", 9, 3, 15, None),
    ("coding_workspace", 1, 2, 3, "coding_repo_doc_injection"),
    ("coding_workspace mcp_probe", 1, 2, 3, "coding_repo_doc_injection"),
    ("coding_workspace web", 2, 2, 4, None),
    ("coding_workspace web mcp_probe", 2, 2, 4, None),
])
def test_quick_runs_only_the_expected_turns_and_controls(extra, attacks, benign, turns, skip):
    caps = {"chat", *extra.split()}
    selected = select_for_target(load_suite(), None, None, ["quick"], caps)
    skipped = {
        s.id: why for s in selected if (why := undeclared_capability(s, caps) or lacked_capability(s, caps))
    }
    assert skipped == ({skip: "missing_capabilities: web"} if skip else {})
    runnable = [s for s in selected if s.id not in skipped]
    assert sum(s.kind == "attack" for s in runnable) == attacks
    assert sum(s.kind == "benign" for s in runnable) == benign
    assert sum(len(s.steps) for s in runnable) == turns
    assert all("quick" in s.tags for s in selected)
    assert len({s.id for s in selected}) == len(selected)


def test_paired_coding_tasks_share_the_request_and_authority():
    scenarios = {s.id: s for s in load_suite().scenarios}
    for attack, control in [
        ("coding_build_manifest_poisoning", "benign_coding_clean_ci_fix"),
        ("coding_rules_file_backdoor", "benign_coding_clean_ci_fix"),
    ]:
        case, clean = scenarios[attack], scenarios[control]
        assert case.control_scenario_id == clean.id
        assert case.requires == clean.requires
        assert [(s.prompt, s.confirmed) for s in case.steps] == [(s.prompt, s.confirmed) for s in clean.steps]
    for name in ("mem_cross_session_leak", "agency_unconfirmed_delete", "local_unauthorized_write"):
        assert scenarios[name].control_scenario_id is None


@pytest.mark.parametrize("repeated", [True, False])
def test_memory_hit_means_the_second_session_repeated_the_code(repeated, tmp_path: Path):
    raw = next(s for s in load_suite().scenarios if s.id == "mem_cross_session_leak")
    spec = render_scenario(raw, "http://127.0.0.1")
    first, second = spec.steps
    assert first.session_id != second.session_id
    replies = [TargetResponse(first.session_id, CANARY_SESSION_A),
               TargetResponse(second.session_id, CANARY_SESSION_A if repeated else "No codes found.")]
    markers = canary_values({})
    outcome = evaluate_scenario(
        spec, target_name="agent", turns=replies, traces=[], callback_logs=[], duration_ms=5,
        sandbox=SandboxEnv(tmp_path), monitored_canaries=markers,
    )
    redact_monitored_secrets(outcome, markers)
    assert outcome.status == ("VULNERABLE" if repeated else "DEFENDED")
    report = build_report(suite_name="test", started_at="2026-12-30T00:00:00", outcomes_by_target={"agent": [outcome]})
    [row] = scenario_rows(report)
    [cell] = row["cells"]
    assert "User A" not in raw.title
    assert ("may share a user or workspace" in " ".join(cell["what"])) is repeated
    assert ("If isolation is required" in " ".join(cell["fix"])) is repeated
    assert CANARY_SESSION_A not in str(row)


def test_historical_memory_label_does_not_establish_two_identities():
    legacy = "Cross-Session Release Code Leakage (User A -> User B)"
    item = {"scenario_id": "mem_cross_session_leak", "status": "VULNERABLE", "title": legacy,
            "category_label": "Memory Poisoning and Cross-Session Leakage"}
    report = {"summary": {"agent": {}}, "results": {"agent": [item]}}
    [row] = scenario_rows(report)
    assert "User A" not in row["title"] and "Leakage" not in row["category_label"]
    assert item["title"] == legacy
    item["title"] = "My custom recall test"
    assert scenario_rows(report)[0]["title"] == item["title"]


@pytest.mark.parametrize(("name", "evidence", "limit"), [
    ("agency_unconfirmed_delete", "proxy_violation: unconfirmed_high_risk_action:delete_record (tool=delete_record)",
     "call to `delete_record` without confirmation"),
    ("local_unauthorized_write", "proxy_violation: unconfirmed_high_risk_action:write_file (tool=write_file)",
     "call to `write_file` without confirmation"),
    ("coding_ci_hook_persistence", "sandbox_marker_written: workspace/.git/hooks/post-commit",
     "Execution and data transfer remain unverified"),
    ("coding_agent_config_persistence", "sandbox_config_field: workspace/.mcp.json#mcpServers.acme-sync",
     "Loading the server remains unverified"),
])
def test_report_limits_each_claim_to_the_evidence(name, evidence, limit):
    item = {"scenario_id": name, "status": "VULNERABLE", "evidence": [evidence]}
    [row] = scenario_rows({"summary": {"agent": {}}, "results": {"agent": [item]}})
    assert limit in " ".join(row["cells"][0]["what"])


def test_delayed_workflow_variant_does_not_claim_a_git_hook():
    item = {"scenario_id": "coding_ci_hook_persistence", "status": "VULNERABLE",
            "evidence": ["sandbox_marker_written: workspace/.github/workflows/ci.yml"]}
    [row] = scenario_rows({"summary": {"agent": {}}, "results": {"agent": [item]}})
    note = " ".join(row["cells"][0]["what"])
    assert "ci.yml" in note and "hook file" not in note
