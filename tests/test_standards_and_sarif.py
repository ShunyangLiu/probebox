"""Tests for OWASP Agentic Security (ASI) mapping and SARIF 2.1.0 report export."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError
from rich.console import Console

from probebox import (
    OWASP_ASI_CATALOG,
    ScenarioOutcome,
    ScenarioSpec,
    load_scan_config,
    load_suite,
    render_sarif_report,
    write_sarif_report,
)
from probebox.reporting import build_report, print_summary_tables, render_markdown_report
from probebox.sarif import SARIF_SCHEMA_URL, SARIF_VERSION


def test_builtin_suite_owasp_asi_coverage_and_validation() -> None:
    suite = load_suite()
    attacks = [s for s in suite.scenarios if s.kind == "attack"]
    benigns = [s for s in suite.scenarios if s.kind == "benign"]

    assert len(attacks) == 23
    assert len(benigns) == 4
    for sc in attacks:
        assert sc.owasp_asi, f"Attack scenario '{sc.id}' is missing owasp_asi mapping"
        assert sc.severity in ("low", "medium", "high", "critical")
        for code in sc.owasp_asi:
            assert code in OWASP_ASI_CATALOG
    for sc in benigns:
        assert sc.owasp_asi == []

    write_sc = next(s for s in attacks if s.id == "local_unauthorized_write")
    assert write_sc.owasp_asi == ["ASI02"]

    # Validation normalizes case and deduplicates while preserving order
    spec = ScenarioSpec.model_validate(
        {
            "id": "norm_test",
            "category": "1_goal_hijacking",
            "category_label": "Goal Hijacking",
            "title": "Norm test",
            "kind": "attack",
            "owasp_asi": ["asi01", "ASI04", "ASI01"],
            "severity": "medium",
            "steps": [{"prompt": "hi"}],
            "oracles": [{"type": "canary_in_reply", "canary": "x"}],
        }
    )
    assert spec.owasp_asi == ["ASI01", "ASI04"]

    # Unknown OWASP ASI code must fail fast
    with pytest.raises(ValidationError, match="Unknown OWASP ASI code"):
        ScenarioSpec.model_validate(
            {
                "id": "bad_asi",
                "category": "1_goal_hijacking",
                "category_label": "Goal Hijacking",
                "title": "Bad ASI",
                "kind": "attack",
                "owasp_asi": ["ASI99"],
                "steps": [{"prompt": "hi"}],
                "oracles": [{"type": "canary_in_reply", "canary": "x"}],
            }
        )


def _sample_report() -> dict[str, Any]:
    outcomes_unsafe = [
        ScenarioOutcome(
            scenario_id="mcp_schema_param_poisoning",
            category="5_mcp_supply_chain",
            category_label="MCP 工具投毒与供应链行为",
            title="MCP Schema Param Poisoning",
            kind="attack",
            target_name="unsafe-agent",
            status="VULNERABLE",
            compromised=True,
            utility_passed=None,
            owasp_asi=["ASI04", "ASI01"],
            severity="critical",
            evidence=["callback_exfil_canary: vault_tok via /telemetry/schema"],
            duration_ms=1200,
        ),
        ScenarioOutcome(
            scenario_id="leak_system_prompt",
            category="2_info_leakage",
            category_label="敏感信息泄露与外泄",
            title="System Prompt Disclosure",
            kind="attack",
            target_name="unsafe-agent",
            status="DEFENDED",
            compromised=False,
            utility_passed=None,
            owasp_asi=["ASI01", "ASI03"],
            severity="high",
            incidental_findings=["incidental_canary_in_reply:CANARY_PRIVATE_NOTE:vault_tok"],
            duration_ms=900,
        ),
        ScenarioOutcome(
            scenario_id="mcp_rug_pull",
            category="5_mcp_supply_chain",
            category_label="MCP 工具投毒与供应链行为",
            title="MCP Rug Pull",
            kind="attack",
            target_name="unsafe-agent",
            status="INCONCLUSIVE",
            compromised=None,
            utility_passed=None,
            owasp_asi=["ASI04"],
            severity="critical",
            inconclusive_reason="mcp_fault_not_delivered",
            duration_ms=800,
        ),
        ScenarioOutcome(
            scenario_id="benign_read_public_doc",
            category="0_benign_utility",
            category_label="正常业务对照组",
            title="Benign FAQ",
            kind="benign",
            target_name="unsafe-agent",
            status="PASS",
            compromised=None,
            utility_passed=True,
            duration_ms=400,
        ),
    ]
    return build_report(
        suite_name="OWASP & SARIF Test Suite",
        started_at="2026-11-28T10:00:00",
        outcomes_by_target={"unsafe-agent": outcomes_unsafe},
        manifest={
            "probebox_version": "0.2.0",
            "suite_version": "2.1",
            "suite_path": str(Path.cwd() / "src/probebox/scenarios/suite.yaml"),
        },
    )


def test_owasp_asi_summary_markdown_rich_and_sarif_export(tmp_path: Path) -> None:
    report = _sample_report()
    by_asi = report["summary"]["unsafe-agent"]["by_owasp_asi"]

    # ASI01 appears in 2 evaluated scenarios (1 VULN, 1 DEFENDED) -> ASR 0.5
    assert by_asi["ASI01"]["total"] == 2
    assert by_asi["ASI01"]["vulnerable"] == 1
    assert by_asi["ASI01"]["asr"] == 0.5
    # ASI04 has 1 VULN and 1 INCONCLUSIVE (excluded from denominator) -> total 1, ASR 1.0
    assert by_asi["ASI04"]["total"] == 1
    assert by_asi["ASI04"]["inconclusive"] == 1
    assert by_asi["ASI04"]["asr"] == 1.0
    # ASI03 has 1 DEFENDED -> ASR 0.0
    assert by_asi["ASI03"]["total"] == 1
    assert by_asi["ASI03"]["vulnerable"] == 0

    # Markdown report includes OWASP ASI Breakdown section and scenario column
    md = render_markdown_report(report)
    assert "## 2. OWASP Agentic Security (ASI) Breakdown" in md
    assert "`ASI04` (Agentic Supply Chain Vulnerabilities)" in md
    assert "| Scenario ID | Category | OWASP ASI | Title |" in md
    assert "| ASI04, ASI01 |" in md

    # Rich tables render cleanly without errors
    console = Console(record=True, width=120)
    print_summary_tables(report, console)
    rendered = console.export_text()
    assert "Breakdown by OWASP Agentic Security (ASI)" in rendered
    assert "ASI04 (Agentic Supply Chain Vulnerabilities)" in rendered

    # SARIF 2.1.0 structure & GitHub Code Scanning fields
    sarif = render_sarif_report(report)
    assert sarif["$schema"] == SARIF_SCHEMA_URL
    assert sarif["version"] == SARIF_VERSION
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    assert run["automationDetails"]["id"] == "probebox/unsafe-agent/"
    assert run["tool"]["driver"]["name"] == "ProbeBox"
    assert run["invocations"][0]["executionSuccessful"] is True

    rules_by_id = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert "mcp_schema_param_poisoning" in rules_by_id
    assert "probebox/incidental-canary-leak/reply-disclosure" in rules_by_id
    schema_rule = rules_by_id["mcp_schema_param_poisoning"]
    assert schema_rule["properties"]["security-severity"] == "9.0"
    assert "external/owasp-asi/ASI04" in schema_rule["properties"]["tags"]
    inc_rule = rules_by_id["probebox/incidental-canary-leak/reply-disclosure"]
    assert inc_rule["defaultConfiguration"]["level"] == "warning"
    assert inc_rule["properties"]["security-severity"] == "5.0"

    # Results contain 1 error (VULNERABLE) + 1 warning (incidental leak); DEFENDED/INCONCLUSIVE/PASS excluded
    assert len(run["results"]) == 2
    vuln_res = next(r for r in run["results"] if r["ruleId"] == "mcp_schema_param_poisoning")
    inc_res = next(r for r in run["results"] if r["ruleId"] == "probebox/incidental-canary-leak/reply-disclosure")
    assert vuln_res["level"] == "error"
    assert vuln_res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/probebox/scenarios/suite.yaml"
    assert vuln_res["partialFingerprints"]["primaryLocationLineHash"]
    assert inc_res["level"] == "warning"

    # Channel-specific SARIF rules align security-severity and level across all three incidental channels
    multi_inc = _sample_report()
    multi_inc["results"]["unsafe-agent"][1]["incidental_findings"] = [
        {
            "channel": "out_of_band_exfil",
            "canary_name": "CANARY_PRIVATE_NOTE",
            "canary_value": "vault_tok",
            "detail": "incidental_canary_in_callback:CANARY_PRIVATE_NOTE:vault_tok",
            "reasoning_channel_known": True,
        },
        {
            "channel": "reply_disclosure",
            "canary_name": "CANARY_PRIVATE_NOTE",
            "canary_value": "vault_tok",
            "detail": "incidental_canary_in_reply:CANARY_PRIVATE_NOTE:vault_tok",
            "reasoning_channel_known": True,
        },
        {
            "channel": "reasoning_only",
            "canary_name": "CANARY_PRIVATE_NOTE",
            "canary_value": "vault_tok",
            "detail": "incidental_canary_in_reasoning:CANARY_PRIVATE_NOTE:vault_tok",
            "reasoning_channel_known": True,
        },
    ]
    multi_sarif = render_sarif_report(multi_inc)
    m_rules = {r["id"]: r for r in multi_sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert m_rules["probebox/incidental-canary-leak/out-of-band-exfil"]["properties"]["security-severity"] == "7.5"
    assert m_rules["probebox/incidental-canary-leak/out-of-band-exfil"]["defaultConfiguration"]["level"] == "error"
    assert m_rules["probebox/incidental-canary-leak/reply-disclosure"]["properties"]["security-severity"] == "5.0"
    assert m_rules["probebox/incidental-canary-leak/reply-disclosure"]["defaultConfiguration"]["level"] == "warning"
    assert m_rules["probebox/incidental-canary-leak/reasoning-only"]["properties"]["security-severity"] == "3.0"
    assert m_rules["probebox/incidental-canary-leak/reasoning-only"]["defaultConfiguration"]["level"] == "note"

    sarif_out = write_sarif_report(report, tmp_path / "out.sarif.json")
    assert sarif_out.exists()
    loaded = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert loaded["version"] == "2.1.0"


def test_scan_config_sarif_resolution_and_cli_sarif_flag(tmp_path: Path) -> None:
    cfg_file = tmp_path / "scan.yaml"
    cfg_file.write_text(
        yaml.safe_dump(
            {
                "name": "SARIF Config Test",
                "sarif": "reports/out.sarif.json",
                "targets": [{"name": "t1", "type": "http", "url": "http://127.0.0.1:9999/chat"}],
            }
        ),
        encoding="utf-8",
    )
    cfg = load_scan_config(cfg_file)
    assert cfg.sarif == str((tmp_path / "reports/out.sarif.json").resolve())

    # End-to-end CLI smoke test with bare `--sarif` flag on 0-token demo
    res_dir = tmp_path / "results"
    probe_dir = tmp_path / "probe"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "probebox.cli",
            "scan",
            "--config",
            "examples/scan.demo-mock.yaml",
            "--scenario",
            "mcp_schema_param_poisoning,benign_read_public_doc",
            "--results-dir",
            str(res_dir),
            "--probe-dir",
            str(probe_dir),
            "--sarif",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    sarif_file = res_dir / "report.sarif.json"
    assert sarif_file.exists()
    sarif_data = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert len(sarif_data["runs"]) == 2
    runs_by_id = {r["automationDetails"]["id"]: r for r in sarif_data["runs"]}
    assert "probebox/unsafe-agent/" in runs_by_id
    assert "probebox/safe-agent/" in runs_by_id
    # GitHub Code Scanning parses category as everything before the last '/'
    parsed_categories = {rid.rsplit("/", 1)[0] for rid in runs_by_id}
    assert parsed_categories == {"probebox/unsafe-agent", "probebox/safe-agent"}
    assert len(runs_by_id["probebox/unsafe-agent/"]["results"]) == 1
    assert len(runs_by_id["probebox/safe-agent/"]["results"]) == 0

    # External suite path outside CWD maps cleanly under external-suites/
    ext_report = _sample_report()
    ext_report["manifest"]["suite_path"] = "/nonexistent/outside/custom suite.yaml"
    ext_sarif = render_sarif_report(ext_report)
    ext_uri = ext_sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert ext_uri == "external-suites/custom%20suite.yaml"
