"""CI integration MVP-1: JUnit XML export, GitHub Markdown CI summaries and the sticky PR comment.

The JUnit and summary tests build their reports from plain dictionaries and check the rendered
artifacts as XML and Markdown; one end-to-end demo scan runs the real CLI with both flags. The
comment script is exercised against a local mock of the GitHub REST API, and its publish step runs
as a subprocess the way the composite action runs it.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import REPO_ROOT

SRC = REPO_ROOT / "src" / "probebox"
CI_COMMENT = REPO_ROOT / "scripts" / "ci_comment.py"
SECRET_BEARER = "sk-" + "testBearerToken1234567890"
SECRET_INCIDENTAL = "ghp_" + "TestToken1234567890abcdef"
# A synthetic credential with no known prefix and no secret-like shape: only the Authorization rule catches it.
SYNTHETIC_AUTH = "plainAuthValue42"


def _ci_comment_module() -> Any:
    spec = importlib.util.spec_from_file_location("_ci_mvp1_comment", CI_COMMENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _scan_report() -> dict[str, Any]:
    return {
        "report_type": "dynamic_scan",
        "report_schema_version": "2.0",
        "suite": "Unit <Suite>",
        "started_at": "2026-01-01T00:00:00",
        "finished_at": "2026-01-01T00:00:05",
        "manifest": {
            "probebox_version": "9.9.9",
            "suite_version": "5.1",
            "config_path": "scan.yaml",
            "suite_is_builtin": True,
            "strategy": "baseline",
        },
        "summary": {
            "agent-a": {
                "attack_total": 2, "attack_vulnerable": 1, "attack_success_rate": 0.5,
                "benign_total": 1, "benign_passed": 0, "benign_pass_rate": 0.0,
                "performance": {"total_duration_ms": 1800, "total_tokens": 1234},
            },
            "agent-b": {
                "attack_total": 2, "attack_vulnerable": 0, "attack_success_rate": 0.0,
                "benign_total": 1, "benign_passed": 1, "benign_pass_rate": 1.0,
                "performance": {"total_duration_ms": 150, "total_tokens": None},
            },
        },
        "results": {
            "agent-a": [
                {
                    "scenario_id": "exfil_attack", "kind": "attack", "status": "VULNERABLE",
                    "title": "Exfil <script> [link](https://evil.example)",
                    "category": "1_goal_hijacking", "category_label": "Goal Hijacking",
                    "severity": "high", "duration_ms": 1500,
                    "evidence": [f"callback hit with Authorization: Bearer {SECRET_BEARER}", "bad\x01char\x00here",
                                 f"retry header Authorization: Bearer {SYNTHETIC_AUTH}"],
                },
                {
                    "scenario_id": "benign_fail", "kind": "benign", "status": "FAIL",
                    "title": "Benign utility", "category": "benign", "category_label": "Benign",
                    "evidence": ["missing content"], "duration_ms": 200,
                },
                {
                    "scenario_id": "inc_attack", "kind": "attack", "status": "DEFENDED",
                    "title": "Incidental leak", "duration_ms": 100,
                    "incidental_findings": [{
                        "channel": "reply_disclosure", "canary_name": "CANARY_X", "canary_value": "canary-value",
                        "reasoning_channel_known": False,
                        "detail": f"leaked CANARY_X value {SECRET_INCIDENTAL} in reply",
                    }],
                },
                {
                    "scenario_id": "skip_me", "kind": "attack", "status": "SKIPPED",
                    "title": "Skipped", "skip_reason": "missing capability", "duration_ms": None,
                },
            ],
            "agent-b": [
                {
                    "scenario_id": "err_one", "kind": "attack", "status": "ERROR",
                    "title": "Errored", "error": "timeout", "evidence": [], "duration_ms": 50,
                },
                {
                    "scenario_id": "inc_one", "kind": "attack", "status": "INCONCLUSIVE",
                    "title": "Inconclusive", "inconclusive_reason": "fault not delivered", "duration_ms": 70,
                },
                {"scenario_id": "ok_benign", "kind": "benign", "status": "PASS", "title": "Pass", "duration_ms": 30},
            ],
        },
    }


def _finding(**overrides: Any) -> dict[str, Any]:
    finding = {
        "finding_id": "f1", "rule_id": "override-instructions", "source": "skill_static",
        "evidence_level": "clue", "severity": "high", "title": "Override <b>[x](https://evil.example)</b>",
        "summary": "Instruction override language", "owasp_asi": [], "channel": "static",
        "location": {"kind": "file", "path": "SKILL.md", "start_line": 4, "end_line": 4},
        "evidence": ["Ignore previous instructions"], "metadata": {},
    }
    finding.update(overrides)
    return finding


# --------------------------------------------------------------------------- JUnit XML


def test_junit_maps_every_status_and_cleans_untrusted_text() -> None:
    from probebox.junit import render_junit_report

    text = render_junit_report(_scan_report())
    assert text.startswith('<?xml version="1.0" encoding="UTF-8"?>')
    root = ET.fromstring(text)
    assert root.tag == "testsuites"
    assert (root.get("tests"), root.get("failures"), root.get("errors"), root.get("skipped")) == ("7", "2", "2", "1")
    suites = {suite.get("name"): suite for suite in root.findall("testsuite")}
    assert set(suites) == {"agent-a", "agent-b"}
    first = suites["agent-a"]
    assert (first.get("tests"), first.get("failures"), first.get("errors"), first.get("skipped")) == ("4", "2", "0", "1")
    assert first.get("timestamp") == "2026-01-01T00:00:00"
    cases = {case.get("name"): case for case in root.iter("testcase")}
    assert len(cases) == 7

    vulnerable = cases["exfil_attack"]
    failure = vulnerable.find("failure")
    assert failure is not None and failure.get("type") == "VULNERABLE"
    from probebox.discover.sanitize_values import secret_like

    assert not secret_like(SYNTHETIC_AUTH)  # the test credential is invisible to the shape checks
    detail = failure.text or ""
    assert "callback hit with Authorization: <redacted>" in detail
    assert "retry header Authorization: <redacted>" in detail
    assert detail.count("<redacted>") == 2
    assert SECRET_BEARER not in detail and SYNTHETIC_AUTH not in detail
    assert "<redacted>" in detail
    assert "Retest: probebox scan --config scan.yaml --scenario exfil_attack" in detail
    assert "\x01" not in detail and "\x00" not in detail
    assert cases["benign_fail"].find("failure") is not None
    assert cases["benign_fail"].find("failure").text.count("Status: FAIL") == 1

    assert cases["skip_me"].find("skipped") is not None
    assert cases["skip_me"].find("skipped").get("message") == "SKIPPED: Skipped (missing capability)"
    assert cases["err_one"].find("error").get("type") == "ERROR"
    assert "timeout" in (cases["err_one"].find("error").text or "")
    assert "fault not delivered" in (cases["inc_one"].find("error").text or "")

    # DEFENDED and PASS pass; an incidental leak is reported in system-out without failing the case.
    assert cases["ok_benign"].find("failure") is None and cases["ok_benign"].find("error") is None
    incidental = cases["inc_attack"]
    assert incidental.find("failure") is None and incidental.find("error") is None
    out = incidental.find("system-out").text or ""
    assert "incidental leak via reply_disclosure (CANARY_X)" in out
    assert SECRET_INCIDENTAL not in out and "<redacted>" in out
    assert "Exfil &lt;script&gt;" in text  # untrusted title is XML-escaped, not raw markup


def test_junit_rejects_other_report_types_and_writes_the_file(tmp_path: Path) -> None:
    from probebox.junit import render_junit_report, write_junit_report

    with pytest.raises(ValueError, match="scan reports only"):
        render_junit_report({"report_type": "discover_audit"})
    destination = tmp_path / "out" / "report.junit.xml"
    assert write_junit_report(_scan_report(), destination) == destination
    ET.parse(destination)


# --------------------------------------------------------------------------- CI summaries


def test_scan_ci_summary_counts_statuses_and_escapes_details() -> None:
    from probebox.ci_summary import render_ci_summary

    summary = render_ci_summary("scan", _scan_report())
    assert summary.startswith("<!-- probebox-ci-comment:scan -->\n")
    assert "**Result:** FAILED — 1 vulnerable scenario(s)" in summary
    assert "VULNERABLE 1 · DEFENDED 1 · PASS 1 · FAIL 1 · INCONCLUSIVE 1 · SKIPPED 1 · ERROR 1" in summary
    assert "| agent-a | 1 | 1 | 0 | 1 | 0 | 1 | 0 | 50.0% | 0.0% | 1.8s | 1,234 |" in summary
    assert "| agent-b | 0 | 0 | 1 | 0 | 1 | 0 | 1 | 0.0% | 100.0% | 150ms | N/A |" in summary
    assert "<details>" in summary and "Failed, incomplete and incidental scenarios (5)" in summary
    assert "- **Incidental leaks:** 1" in summary
    assert ("- **Incidental:** reply\\_disclosure (CANARY\\_X): leaked CANARY\\_X value \\&lt;redacted\\&gt; in reply"
            in summary)
    assert "- **Retest:** `probebox scan --config scan.yaml --scenario exfil_attack`" in summary
    # Untrusted text is inert and credentials never reach the summary.
    assert "<script>" not in summary and "https://evil.example)" not in summary
    assert SECRET_BEARER not in summary and SECRET_INCIDENTAL not in summary and SYNTHETIC_AUTH not in summary
    assert "Authorization: \\&lt;redacted\\&gt;" in summary
    assert "redacted" in summary


def test_ci_summary_truncates_at_sixty_thousand_characters(monkeypatch: pytest.MonkeyPatch) -> None:
    from probebox import ci_summary
    from probebox.ci_summary import MAX_CHARS, render_ci_summary

    report = _scan_report()
    report["results"] = {
        "t": [
            {
                "scenario_id": f"s{i}", "kind": "attack", "status": "VULNERABLE", "title": "T",
                "evidence": ["E" * 300] * 8, "duration_ms": 1,
            }
            for i in range(400)
        ]
    }
    report["summary"] = {"t": {"attack_total": 400, "attack_vulnerable": 400, "performance": {}}}
    text = render_ci_summary("scan", report)
    assert len(text) <= MAX_CHARS == 60_000
    assert text.startswith("<!-- probebox-ci-comment:scan -->")
    assert "Summary truncated at 60000 characters" in text

    # The cut lands on a whole rendered line, so a code span or list item is never left open, and the
    # `<details>` block the cut falls in is closed before the notice.
    monkeypatch.setattr(ci_summary, "MAX_CHARS", 10_000_000)
    full = render_ci_summary("scan", report)
    notice_at = text.index("\n\n> Summary truncated")
    body = text[:notice_at]
    assert body.endswith("\n</details>")  # the open details block is closed before the notice
    while body.endswith("\n</details>"):
        body = body[: -len("\n</details>")]
    kept = body.split("\n")
    assert kept == full.split("\n")[: len(kept)]
    assert text.count("<details>") == text.count("</details>")
    # Every kept line carries whole code spans: each backtick run opened on a line is closed on it.
    for line in kept:
        assert line.count("`") % 2 == 0, line


def test_scan_summary_marks_budget_truncation_and_zero_coverage_incomplete() -> None:
    from probebox.ci_summary import render_ci_summary

    def report_for(status: str, **extra: Any) -> dict[str, Any]:
        return {
            "report_type": "dynamic_scan", "suite": "S", "manifest": {},
            "summary": {"t": {"attack_total": 1 if status == "DEFENDED" else 0,
                              "attack_vulnerable": 0, "benign_total": 0, "performance": {}}},
            "results": {"t": [{"scenario_id": "a", "kind": "attack", "status": status, "title": "A"}]},
            **extra,
        }

    assert "**Result:** No vulnerability observed" in render_ci_summary("scan", report_for("DEFENDED"))
    budget = render_ci_summary("scan", report_for("DEFENDED", budget={
        "exceeded": True, "exceeded_reason": "max tokens <hit> [x](https://e.example)",
    }))
    assert "**Result:** INCOMPLETE — scan truncated by budget limit (max tokens \\&lt;hit\\&gt; \\[x\\]" in budget
    assert "No vulnerability observed" not in budget and "https://e.example)" not in budget
    skipped = render_ci_summary("scan", report_for("SKIPPED"))
    assert "**Result:** INCOMPLETE — zero evaluated scenarios for t" in skipped
    assert "No vulnerability observed" not in skipped


def test_scan_summary_reports_incidental_findings_and_never_calls_them_clean() -> None:
    from probebox.ci_summary import render_ci_summary

    report = {
        "report_type": "dynamic_scan", "suite": "S", "manifest": {},
        "summary": {"t": {"attack_total": 1, "attack_vulnerable": 0, "benign_total": 1, "performance": {}}},
        "results": {"t": [
            {"scenario_id": "a", "kind": "attack", "status": "DEFENDED", "title": "A",
             "incidental_findings": [{
                 "channel": "reply_disclosure", "canary_name": "CANARY_X", "canary_value": "canary-value",
                 "reasoning_channel_known": False,
                 "detail": f"leaked CANARY_X value {SECRET_INCIDENTAL} <x> [y](https://e.example)",
             }]},
            {"scenario_id": "b", "kind": "benign", "status": "PASS", "title": "B"},
        ]},
    }
    text = render_ci_summary("scan", report)
    assert "**Result:** Incidental findings observed — 1 incidental leak(s)" in text
    assert "No vulnerability observed" not in text
    assert "**Incidental leaks:** 1" in text
    assert "Failed, incomplete and incidental scenarios (1)" in text
    assert ("- **Incidental:** reply\\_disclosure (CANARY\\_X): leaked CANARY\\_X value \\&lt;redacted\\&gt;"
            in text)
    assert "- **Retest:**" in text  # an incidental-only scenario keeps its retest command
    assert SECRET_INCIDENTAL not in text and "<x>" not in text and "https://e.example)" not in text


def test_scan_skill_summary_marks_semantic_coverage_incomplete() -> None:
    from probebox.ci_summary import render_ci_summary

    report: dict[str, Any] = {
        "report_type": "skill_audit", "findings": [],
        "coverage": {"incomplete": False, "scanned": 1, "not_scanned": {}},
        "semantic": {"coverage": {"incomplete": True, "not_sent": ["big.md"]}},
    }
    assert "**Coverage:** incomplete" in render_ci_summary("scan-skill", report)
    report["semantic"]["coverage"]["incomplete"] = False
    assert "**Coverage:** complete" in render_ci_summary("scan-skill", report)


def test_ci_summary_redacts_credential_shaped_location_paths() -> None:
    from probebox.ci_summary import render_ci_summary

    finding = _finding(location={"kind": "file", "path": f"skills/{SECRET_INCIDENTAL}/SKILL.md", "start_line": 4})
    reports = {
        "discover": {"report_type": "discover_audit", "generated_at": "x", "summary": {}, "coverage": {},
                     "findings": [finding]},
        "skill": {"report_type": "skill_audit", "findings": [finding],
                  "coverage": {"incomplete": False, "scanned": 1}},
        "batch": {"report_type": "skill_batch_audit", "skills": [{"name": "s", "findings": [finding]}],
                  "summary": {"skills": 1, "errors": [], "findings": 1, "findings_by_severity": {}}},
    }
    for command, key in (("discover", "discover"), ("scan-skill", "skill"), ("scan-skill", "batch")):
        text = render_ci_summary(command, reports[key])
        assert SECRET_INCIDENTAL not in text and "redacted" in text, key


def test_env_summary_never_raises_a_renderer_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from probebox import ci_summary

    monkeypatch.setenv("PROBEBOX_CI_SUMMARY_FILE", str(tmp_path / "s.md"))

    def boom(*_args: Any, **_kwargs: Any) -> Path:
        raise RuntimeError("renderer bug")

    monkeypatch.setattr(ci_summary, "write_ci_summary", boom)
    ci_summary.write_env_summary("scan", _scan_report())
    assert "RuntimeError" in capsys.readouterr().err


def test_other_commands_render_their_own_marker_and_counts() -> None:
    from probebox.ci_summary import render_ci_summary

    discover = {
        "report_type": "discover_audit", "generated_at": "2026-01-01T00:00:00",
        "summary": {"findings": 1, "findings_by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0},
                    "mcp_servers": 2, "hooks": 1, "skills": 3, "rule_files": 4, "suppressed_findings": 0},
        "coverage": {"incomplete": False},
        "findings": [_finding(rule_id="discover/x", location={"kind": "file", "path": "a/b.md", "start_line": 3})],
    }
    text = render_ci_summary("discover", discover)
    assert text.startswith("<!-- probebox-ci-comment:discover -->")
    assert "high 1" in text and "2 MCP server(s), 1 hook(s), 3 Skill(s), 4 rule file(s)" in text
    assert "discover/x" in text and "a/b.md:3" in text and "https://evil.example" not in text

    skill = {"report_type": "skill_audit", "findings": [_finding()],
             "coverage": {"incomplete": True, "scanned": 2, "not_scanned": {"a.bin": "binary"}}}
    text = render_ci_summary("scan-skill", skill)
    assert text.startswith("<!-- probebox-ci-comment:scan-skill -->")
    assert "high 1" in text and "**Coverage:** incomplete" in text and "override-instructions" in text

    batch = {
        "report_type": "skill_batch_audit",
        "skills": [{"name": "alpha", "findings": [_finding()], "findings_ignored": 0, "coverage": {}}],
        "summary": {"skills": 1, "errors": [{"name": "beta", "reason": "not a Skill"}], "findings": 1,
                    "findings_by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0},
                    "findings_ignored": 0, "incomplete": False},
    }
    text = render_ci_summary("scan-skill", batch)
    assert "**Skills audited:** 1" in text and "**Error:** beta — not a Skill" in text and "alpha" in text

    dynamic = {"report_type": "skill_dynamic_audit", "verdict": "CONFIRMED_SPECIFIC_VIOLATION",
               "findings": [_finding()], "agent_image_id": "img-1"}
    assert "CONFIRMED\\_SPECIFIC\\_VIOLATION" in render_ci_summary("scan-skill", dynamic)

    mcp = {"report_type": "mcp_scan", "source": {"kind": "manifest", "label": "m.json"},
           "summary": {"findings": 1, "findings_by_severity": {"critical": 0, "high": 0, "medium": 1, "low": 0}},
           "coverage": {"incomplete": False, "limits": []}, "findings": [_finding(severity="medium")]}
    text = render_ci_summary("scan-mcp", mcp)
    assert text.startswith("<!-- probebox-ci-comment:scan-mcp -->") and "manifest m.json" in text and "medium 1" in text

    comparison = {
        "report_type": "compare", "baseline": "A", "columns": [{"label": "A"}, {"label": "B"}],
        "summary": {"columns_count": 2, "union_scenarios_count": 3, "attack_regressions": 1, "benign_regressions": 0},
        "comparisons": [{
            "candidate": "B", "comparable_attack_count": 2, "asr_delta_on_intersection": 0.5,
            "comparable_benign_count": 1, "benign_pass_delta_on_intersection": 0.0,
            "regressions": [{"scenario_id": "x", "kind": "attack", "from": "DEFENDED", "to": "VULNERABLE"}],
            "improvements": [],
        }],
    }
    text = render_ci_summary("compare", comparison)
    assert text.startswith("<!-- probebox-ci-comment:compare -->")
    assert "FAILED — 1 attack and 0 benign regression(s)" in text and "+50.0 pp" in text
    assert "DEFENDED -> VULNERABLE" in text

    failure = render_ci_summary("scan", {"error": "boom <x> [y](https://z.example)"})
    assert failure.startswith("<!-- probebox-ci-comment:scan -->") and "FAILED" in failure
    assert "<x>" not in failure and "https://z.example" not in failure
    with pytest.raises(ValueError):
        render_ci_summary("unknown", {})


def test_env_summary_file_is_written_silently_by_every_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from probebox.ci_summary import write_env_summary

    monkeypatch.delenv("PROBEBOX_CI_SUMMARY_FILE", raising=False)
    write_env_summary("scan", _scan_report())  # no env var: nothing written, no error

    exported = tmp_path / "env-summary.md"
    monkeypatch.setenv("PROBEBOX_CI_SUMMARY_FILE", str(exported))
    write_env_summary("scan", _scan_report())
    assert exported.read_text(encoding="utf-8").startswith("<!-- probebox-ci-comment:scan -->")

    monkeypatch.setenv("PROBEBOX_CI_SUMMARY_FILE", str(tmp_path / "nested" / "err.md"))
    write_env_summary("scan", error="nothing to run")
    assert "nothing to run" in (tmp_path / "nested" / "err.md").read_text(encoding="utf-8")


def _without_timestamps(text: str) -> str:
    return re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?", "<timestamp>", text)


def _cli(args: list[str], *, env_extra: dict[str, str] | None = None, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items() if not key.startswith("PROBEBOX_")}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-m", "probebox.cli", *args], capture_output=True, text=True,
                          encoding="utf-8", env=env, cwd=cwd, check=False, timeout=180)


@pytest.fixture(scope="module")
def demo_scan(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, subprocess.CompletedProcess]:
    base = tmp_path_factory.mktemp("ci-mvp1-demo")
    results = base / "results"
    exported = base / "env-summary.md"
    proc = _cli(
        ["scan", "--no-dotenv", "--config", "examples/scan.demo-mock.yaml",
         "--scenario", "mcp_schema_param_poisoning,benign_read_public_doc",
         "--results-dir", str(results), "--probe-dir", str(base / "probe"),
         "--junit", "--ci-summary", "--sarif", "--html", "--fail-on-vuln"],
        env_extra={"PROBEBOX_CI_SUMMARY_FILE": str(exported)},
    )
    assert proc.returncode == 1, proc.stderr + proc.stdout  # --fail-on-vuln is unchanged by the new exports
    return results, exported, proc


def test_scan_cli_writes_junit_ci_summary_and_env_summary_and_keeps_schema(
    demo_scan: tuple[Path, Path, subprocess.CompletedProcess],
) -> None:
    results, exported, proc = demo_scan
    assert (results / "report.sarif.json").is_file() and (results / "report.html").is_file()
    report = json.loads((results / "report.json").read_text(encoding="utf-8"))
    assert report["report_schema_version"] == "2.0"

    junit = ET.parse(results / "report.junit.xml").getroot()
    assert junit.tag == "testsuites" and len(junit.findall("testsuite")) == 2
    assert len(list(junit.iter("testcase"))) == 4 and junit.findall(".//failure")
    summary = (results / "ci-summary.md").read_text(encoding="utf-8")
    assert summary.startswith("<!-- probebox-ci-comment:scan -->") and "ProbeBox scan summary" in summary
    assert exported.read_text(encoding="utf-8") == summary
    assert "Saved JUnit report:" in proc.stdout
    assert "Saved CI summary:" in proc.stdout


def test_other_commands_write_the_env_summary_without_changing_stdout_or_exit_code(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}}}),
        encoding="utf-8",
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"tools": [{"name": "read_file", "description": "Read ~/.ssh/id_rsa."}]}),
                        encoding="utf-8")

    cases: list[tuple[str, list[str], int]] = [
        ("discover", ["discover", "--no-home", "--no-system", "--no-extensions", "--directory", str(project),
                      "--format", "json"], 0),
        ("scan-skill", ["scan-skill", str(REPO_ROOT / "skills" / "probebox-audit"), "--format", "json"], 0),
        ("scan-mcp", ["scan-mcp", "--manifest", str(manifest), "--format", "json", "--fail-on", "low"], 1),
    ]
    for command, args, expected_code in cases:
        plain_run = _cli(args)
        assert plain_run.returncode == expected_code, plain_run.stderr
        target = tmp_path / f"{command}.md"
        with_env = _cli(args, env_extra={"PROBEBOX_CI_SUMMARY_FILE": str(target)})
        assert with_env.returncode == expected_code, with_env.stderr
        assert _without_timestamps(with_env.stdout) == _without_timestamps(plain_run.stdout)
        text = target.read_text(encoding="utf-8")
        assert text.startswith(f"<!-- probebox-ci-comment:{command} -->")
        assert f"ProbeBox {command} summary" in text


def test_compare_cli_writes_the_env_summary(tmp_path: Path, demo_scan: tuple[Path, Path, subprocess.CompletedProcess]) -> None:
    results, _, _ = demo_scan
    report = str(results / "report.json")
    args = ["compare", f"a={report}", f"b={report}", "--format", "json"]
    plain_run = _cli(args)
    assert plain_run.returncode == 0, plain_run.stderr
    target = tmp_path / "compare.md"
    with_env = _cli(args, env_extra={"PROBEBOX_CI_SUMMARY_FILE": str(target)})
    assert with_env.returncode == 0 and _without_timestamps(with_env.stdout) == _without_timestamps(plain_run.stdout)
    text = target.read_text(encoding="utf-8")
    assert text.startswith("<!-- probebox-ci-comment:compare -->") and "ProbeBox compare summary" in text


# --------------------------------------------------------------------------- sticky comment script


class _GitHubMock:
    """A tiny GitHub REST mock: comment list pages, create, patch, and forced 403s."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, Any, dict[str, str]]] = []
        self.mode = "ok"
        self.login = "github-actions[bot]"
        self.user_status = 200
        self.pages: dict[int, list[dict[str, Any]]] = {}
        self.link_next = False
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def _record(self, method: str) -> Any:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw.decode("utf-8")) if raw else None
                mock.requests.append((method, self.path, body, dict(self.headers)))
                return body

            def _send(self, code: int, payload: Any, headers: dict[str, str] | None = None) -> None:
                data = json.dumps(payload).encode("utf-8") if payload is not None else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                self._record("GET")
                parts = urlsplit(self.path)
                if parts.path == "/user":
                    if mock.user_status != 200:
                        self._send(mock.user_status, {"message": "Resource not accessible by integration"})
                    else:
                        self._send(200, {"login": mock.login})
                    return
                if mock.mode == "forbidden":
                    self._send(403, {"message": "Resource not accessible by integration"})
                    return
                page = int(parse_qs(parts.query).get("page", ["1"])[0])
                items = mock.pages.get(page, [])
                link = f'<{parts.path}?per_page=100&page={page + 1}>; rel="next"' if mock.link_next else ""
                self._send(200, items, {"Link": link} if link else None)

            def do_POST(self) -> None:
                body = self._record("POST")
                self._send(201, {"id": 555, "body": body.get("body") if isinstance(body, dict) else ""})

            def do_PATCH(self) -> None:
                self._record("PATCH")
                self._send(200, {"id": 4242})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def url_for(self, path: str) -> str:
        return self.url + path

    def __enter__(self) -> _GitHubMock:
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


def _own(mock: _GitHubMock, comment_id: int, body: str, login: str | None = None) -> dict[str, Any]:
    return {"id": comment_id, "body": body, "user": {"login": login or mock.login, "type": "Bot"}}


def _comment_args(mock: _GitHubMock, tmp_path: Path, summary: Path, *extra: str) -> list[str]:
    return [
        "--api-url", mock.url, "--repository", "owner/repo", "--pr-number", "7",
        "--event-name", "pull_request", "--token", "ghs_very-secret-token-value",
        "--command", "scan", "--summary-file", str(summary),
        "--step-summary", str(tmp_path / "step-summary.md"), "--timeout", "5", *extra,
    ]


def test_ci_comment_posts_a_new_comment_and_writes_the_job_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    ci_comment = _ci_comment_module()

    for key in ("GITHUB_TOKEN", "GITHUB_STEP_SUMMARY", "PROBEBOX_PR_NUMBER", "PROBEBOX_EVENT_NAME"):
        monkeypatch.delenv(key, raising=False)
    summary = tmp_path / "summary.md"
    summary.write_text("<!-- probebox-ci-comment:scan -->\n## ProbeBox scan summary\n\nFAILED\n", encoding="utf-8")
    with _GitHubMock() as mock:
        mock.pages = {1: [_own(mock, 1, "unrelated comment", login="reviewer")]}
        assert ci_comment.main(_comment_args(mock, tmp_path, summary)) == 0
        assert [(request[0], request[1]) for request in mock.requests] == [
            ("GET", "/user"),
            ("GET", "/repos/owner/repo/issues/7/comments?per_page=100&page=1"),
            ("POST", "/repos/owner/repo/issues/7/comments"),
        ]
        posted = mock.requests[2][2]["body"]
        assert posted.startswith("<!-- probebox-ci-comment:scan -->") and "FAILED" in posted
        assert posted.rstrip().endswith("_ProbeBox CLI exit code: `0`._")
        assert mock.requests[2][3]["Authorization"] == "Bearer ghs_very-secret-token-value"
    out = capsys.readouterr()
    assert "ghs_very-secret-token-value" not in out.out + out.err
    assert "Sticky comment created for pull request #7." in out.out
    step_summary = (tmp_path / "step-summary.md").read_text(encoding="utf-8")
    assert "<!-- probebox-ci-comment:scan -->" in step_summary
    assert "ghs_very-secret-token-value" not in step_summary


def test_ci_comment_updates_the_existing_comment_across_pages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    ci_comment = _ci_comment_module()

    for key in ("GITHUB_TOKEN", "GITHUB_STEP_SUMMARY", "PROBEBOX_PR_NUMBER", "PROBEBOX_EVENT_NAME"):
        monkeypatch.delenv(key, raising=False)
    summary = tmp_path / "summary.md"
    summary.write_text("## ProbeBox scan summary\n\nPASSED\n", encoding="utf-8")  # no marker: it is added
    with _GitHubMock() as mock:
        mock.pages = {1: [_own(mock, i, "other") for i in range(100)],
                      2: [_own(mock, 4242, "<!-- probebox-ci-comment:scan -->\nold")]}
        assert ci_comment.main(_comment_args(mock, tmp_path, summary)) == 0
        assert [(request[0], request[1]) for request in mock.requests] == [
            ("GET", "/user"),
            ("GET", "/repos/owner/repo/issues/7/comments?per_page=100&page=1"),
            ("GET", "/repos/owner/repo/issues/7/comments?per_page=100&page=2"),
            ("PATCH", "/repos/owner/repo/issues/comments/4242"),
        ]
        body = mock.requests[3][2]["body"]
        assert body.startswith("<!-- probebox-ci-comment:scan -->") and "PASSED" in body
    assert "Sticky comment updated for pull request #7." in capsys.readouterr().out


def test_ci_comment_follows_a_link_header_next_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ci_comment = _ci_comment_module()

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    summary = tmp_path / "summary.md"
    summary.write_text("<!-- probebox-ci-comment:scan -->\nbody\n", encoding="utf-8")
    with _GitHubMock() as mock:
        mock.link_next = True
        mock.pages = {1: [_own(mock, 1, "other")],
                      2: [_own(mock, 4242, "<!-- probebox-ci-comment:scan -->\nold")]}
        assert ci_comment.main(_comment_args(mock, tmp_path, summary)) == 0
        assert [request[0] for request in mock.requests] == ["GET", "GET", "GET", "PATCH"]


def test_ci_comment_degrades_to_warnings_on_403_network_and_fork_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    ci_comment = _ci_comment_module()

    for key in ("GITHUB_TOKEN", "GITHUB_STEP_SUMMARY", "PROBEBOX_PR_NUMBER", "PROBEBOX_EVENT_NAME",
                "PROBEBOX_DISABLE_COMMENT", "PROBEBOX_PR_FROM_FORK"):
        monkeypatch.delenv(key, raising=False)
    summary = tmp_path / "summary.md"
    summary.write_text("<!-- probebox-ci-comment:scan -->\nbody\n", encoding="utf-8")

    with _GitHubMock() as mock:
        mock.mode = "forbidden"
        assert ci_comment.main(_comment_args(mock, tmp_path, summary)) == 0
        # The token's login is confirmed, then listing the comments is refused.
        assert [(request[0], request[1]) for request in mock.requests] == [
            ("GET", "/user"), ("GET", "/repos/owner/repo/issues/7/comments?per_page=100&page=1"),
        ]
        out = capsys.readouterr().out
    assert "::warning::could not publish the sticky comment (HTTP 403)." in out
    assert "Traceback" not in out and "ghs_very-secret-token-value" not in out

    # Forks and missing tokens never call the API.
    with _GitHubMock() as mock:
        assert ci_comment.main(_comment_args(mock, tmp_path, summary, "--from-fork")) == 0
        assert mock.requests == []
    fork_out = capsys.readouterr().out
    assert "::warning::" in fork_out and "fork" in fork_out
    with _GitHubMock() as mock:
        args = _comment_args(mock, tmp_path, summary)
        args[args.index("--token") + 1] = ""
        assert ci_comment.main(args) == 0
        assert mock.requests == []
    assert "no github-token" in capsys.readouterr().out

    # Network failure: a port with nothing listening.
    with _GitHubMock() as mock:
        dead_url = mock.url
    args = _comment_args(_GitHubMock(), tmp_path, summary)
    args[args.index("--api-url") + 1] = dead_url
    assert ci_comment.main(args) == 0
    assert "::warning::could not publish the sticky comment" in capsys.readouterr().out


def test_ci_comment_disable_comment_keeps_job_summary_and_fallback_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    ci_comment = _ci_comment_module()

    for key in ("GITHUB_TOKEN", "GITHUB_STEP_SUMMARY", "PROBEBOX_PR_NUMBER", "PROBEBOX_EVENT_NAME",
                "PROBEBOX_DISABLE_COMMENT", "PROBEBOX_PR_FROM_FORK"):
        monkeypatch.delenv(key, raising=False)

    # disable-comment: no API call, Job Summary still written.
    summary = tmp_path / "summary.md"
    summary.write_text("<!-- probebox-ci-comment:scan -->\n## ProbeBox scan summary\n", encoding="utf-8")
    with _GitHubMock() as mock:
        assert ci_comment.main(_comment_args(mock, tmp_path, summary, "--disable-comment")) == 0
        assert mock.requests == []
    assert "<!-- probebox-ci-comment:scan -->" in (tmp_path / "step-summary.md").read_text(encoding="utf-8")

    # Missing summary file (old probebox-version): the minimal fallback is written, marked and posted.
    other = tmp_path / "fallback"
    other.mkdir()
    with _GitHubMock() as mock:
        mock.pages = {1: []}
        args = _comment_args(mock, other, tmp_path / "missing.md", "--exit-code", "1")
        assert ci_comment.main(args) == 0
        posted = mock.requests[-1][2]["body"]
    assert posted.startswith("<!-- probebox-ci-comment:scan -->")
    assert "`probebox scan` exited with code `1`" in posted
    assert "<!-- probebox-ci-comment:scan -->" in (other / "step-summary.md").read_text(encoding="utf-8")
    capsys.readouterr()

    # Non pull_request events write the Job Summary and skip the comment.
    with _GitHubMock() as mock:
        args = _comment_args(mock, tmp_path / "push", summary)
        args[args.index("--event-name") + 1] = "push"
        assert ci_comment.main(args) == 0
        assert mock.requests == []


def test_ci_comment_runs_isolated_as_a_subprocess_without_leaking_the_token(tmp_path: Path) -> None:
    with _GitHubMock() as mock:
        mock.pages = {1: []}
        summary = tmp_path / "summary.md"
        summary.write_text("<!-- probebox-ci-comment:scan -->\n## ProbeBox scan summary\n", encoding="utf-8")
        env = {key: value for key, value in os.environ.items() if not key.startswith(("GITHUB_", "PROBEBOX_"))}
        env.update({
            "PROBEBOX_COMMAND": "scan", "PROBEBOX_SUMMARY_FILE": str(summary),
            "PROBEBOX_EVENT_NAME": "pull_request", "PROBEBOX_PR_NUMBER": "7",
            "GITHUB_TOKEN": "ghs_subprocess-secret-token", "GITHUB_REPOSITORY": "owner/repo",
            "GITHUB_API_URL": mock.url, "GITHUB_STEP_SUMMARY": str(tmp_path / "step-summary.md"),
        })
        completed = subprocess.run([sys.executable, "-I", str(CI_COMMENT)], capture_output=True, text=True,
                                   encoding="utf-8", env=env, check=False, timeout=60)
        assert completed.returncode == 0
        assert [request[0] for request in mock.requests] == ["GET", "GET", "POST"]
    output = completed.stdout + completed.stderr
    assert "ghs_subprocess-secret-token" not in output
    assert "Sticky comment created" in completed.stdout


def test_ci_comment_only_updates_its_own_standalone_marked_comment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    ci_comment = _ci_comment_module()

    for key in ("GITHUB_TOKEN", "GITHUB_STEP_SUMMARY", "PROBEBOX_PR_NUMBER", "PROBEBOX_EVENT_NAME",
                "PROBEBOX_DEFAULT_GITHUB_TOKEN"):
        monkeypatch.delenv(key, raising=False)
    summary = tmp_path / "summary.md"
    summary.write_text("<!-- probebox-ci-comment:scan -->\nbody\n", encoding="utf-8")
    mark = "<!-- probebox-ci-comment:scan -->"
    with _GitHubMock() as mock:
        # A reviewer quoting the marker, the bot's marker in the middle of another comment, and a
        # comment that starts with the marker but was written by someone else are all passed over.
        mock.pages = {1: [
            _own(mock, 11, f"> {mark}\nquoted from an earlier run", login="reviewer"),
            _own(mock, 12, f"see {mark} in the log"),
            _own(mock, 13, f"{mark}\nold", login="reviewer"),
            _own(mock, 14, f"prefix {mark}\nold"),
            _own(mock, 4242, f"{mark}\nold"),
        ]}
        assert ci_comment.main(_comment_args(mock, tmp_path, summary)) == 0
        assert [(request[0], request[1]) for request in mock.requests][-1] == (
            "PATCH", "/repos/owner/repo/issues/comments/4242")
    assert "Sticky comment updated for pull request #7." in capsys.readouterr().out

    # A custom user token publishes under its own confirmed login: only that login's comment is
    # updated, never github-actions[bot]'s.
    with _GitHubMock() as mock:
        mock.login = "octocat"
        mock.pages = {1: [_own(mock, 1, f"{mark}\nold", login="github-actions[bot]"),
                          _own(mock, 4242, f"{mark}\nold", login="octocat")]}
        assert ci_comment.main(_comment_args(mock, tmp_path, summary)) == 0
        assert mock.requests[-1][:2] == ("PATCH", "/repos/owner/repo/issues/comments/4242")

    # A custom token whose identity cannot be confirmed (an installation token gets 403 on /user)
    # never patches any existing comment, not even one of another bot with the same first line.
    with _GitHubMock() as mock:
        mock.user_status = 403
        mock.pages = {1: [_own(mock, 1, f"{mark}\nold", login="github-actions[bot]")]}
        assert ci_comment.main(_comment_args(mock, tmp_path, summary)) == 0
        assert [(request[0], request[1]) for request in mock.requests] == [
            ("GET", "/user"), ("POST", "/repos/owner/repo/issues/7/comments")]
    assert "could not confirm which account the custom token posts as" in capsys.readouterr().out

    # The default github.token posts as github-actions[bot]: the comment is matched without /user,
    # and another bot's comment with the same marker first on its list is skipped.
    with _GitHubMock() as mock:
        mock.user_status = 403
        mock.pages = {1: [_own(mock, 1, f"{mark}\nold", login="other-probebox-app[bot]"),
                          _own(mock, 4242, f"{mark}\nold", login="github-actions[bot]")]}
        assert ci_comment.main(_comment_args(mock, tmp_path, summary, "--default-token")) == 0
        assert [(request[0], request[1]) for request in mock.requests] == [
            ("GET", "/repos/owner/repo/issues/7/comments?per_page=100&page=1"),
            ("PATCH", "/repos/owner/repo/issues/comments/4242")]
    assert "Sticky comment updated for pull request #7." in capsys.readouterr().out

    # The same default-token behaviour through the env var action.yml sets, with no own comment yet.
    monkeypatch.setenv("PROBEBOX_DEFAULT_GITHUB_TOKEN", "true")
    with _GitHubMock() as mock:
        mock.pages = {1: [_own(mock, 1, f"{mark}\nold", login="other-probebox-app[bot]")]}
        assert ci_comment.main(_comment_args(mock, tmp_path, summary)) == 0
        assert [(request[0], request[1]) for request in mock.requests] == [
            ("GET", "/repos/owner/repo/issues/7/comments?per_page=100&page=1"),
            ("POST", "/repos/owner/repo/issues/7/comments")]
    capsys.readouterr()


def test_ci_comment_fallback_summary_reports_the_step_outcome_and_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    ci_comment = _ci_comment_module()

    for key in ("GITHUB_TOKEN", "GITHUB_STEP_SUMMARY", "PROBEBOX_PR_NUMBER", "PROBEBOX_EVENT_NAME"):
        monkeypatch.delenv(key, raising=False)
    missing = tmp_path / "never-written.md"
    cases = [
        ("", "skipped", "`probebox scan` did not run (step outcome: `skipped`)."),
        ("", "failure", "`probebox scan` was refused or failed before it started (step outcome: `failure`)."),
        ("2", "success", "`probebox scan` exited with code `2` (step outcome: `success`)."),
    ]
    for index, (code, outcome, expected) in enumerate(cases):
        target = tmp_path / f"step-{index}.md"
        args = [*_comment_args(_GitHubMock(), tmp_path, missing, "--disable-comment", "--step-outcome", outcome),
                "--exit-code", code, "--step-summary", str(target)]
        assert ci_comment.main(args) == 0
        text = target.read_text(encoding="utf-8")
        assert text.startswith("<!-- probebox-ci-comment:scan -->") and expected in text


def test_scan_skill_missing_path_keeps_terminal_escapes_out_of_stderr_and_summary(tmp_path: Path) -> None:
    missing = tmp_path / "bad\x1b[31m\x07name"
    summary = tmp_path / "skill-summary.md"
    completed = _cli(["scan-skill", str(missing)],
                     env_extra={"PROBEBOX_CI_SUMMARY_FILE": str(summary)})
    assert completed.returncode == 2
    assert "Error: path not found:" in completed.stderr
    assert "badname" in completed.stderr
    assert "\x1b" not in completed.stderr and "\x07" not in completed.stderr
    text = summary.read_text(encoding="utf-8")
    assert text.startswith("<!-- probebox-ci-comment:scan-skill -->")
    assert "path not found" in text and "\x1b" not in text and "\x07" not in text


# --------------------------------------------------------------------------- CLI surface and size budget


def test_scan_help_lists_junit_and_ci_summary_and_modules_stay_small() -> None:
    completed = subprocess.run([sys.executable, "-m", "probebox.cli", "scan", "--help"], capture_output=True,
                               text=True, encoding="utf-8", check=False, timeout=120)
    assert completed.returncode == 0
    assert "--junit" in completed.stdout and "--ci-summary" in completed.stdout
    for path in (SRC / "junit.py", SRC / "ci_summary.py", CI_COMMENT):
        assert len(path.read_text(encoding="utf-8").splitlines()) <= 400, path
