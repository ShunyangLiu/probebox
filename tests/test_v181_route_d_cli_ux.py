"""v1.8.1 route D: first-run and preflight CLI polish, without any new scan behavior."""

from __future__ import annotations

import ast
import asyncio
import io
import json
import sys
from pathlib import Path
from typing import Any

import httpx2
import pytest
import yaml
from rich.console import Console

from conftest import REPO_ROOT
from probebox import cli
from probebox.budget import BudgetConfig
from probebox.compare import build_compare_report, print_compare_tables
from probebox.probes.constants import DEFAULT_SUITE_PATH
from probebox.runner_selection import select_for_target
from probebox.scenarios.schema import load_suite


def _run(monkeypatch, capsys, *argv: str) -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "argv", list(argv))
    code = 0
    try:
        cli.main()
    except SystemExit as stopped:
        code = stopped.code if isinstance(stopped.code, int) else 0
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _clear_llm_env(monkeypatch) -> None:
    for name in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL", "OPENAI_BASE_URL", "OPENAI_API_KEY", "OPENAI_MODEL"):
        monkeypatch.delenv(name, raising=False)


# --- demo next steps -------------------------------------------------------------------------


def test_demo_next_steps_do_not_override_preset_capabilities() -> None:
    from probebox.cli_demo import _NEXT_STEPS

    assert not any("--capabilities chat,web" in step for step in _NEXT_STEPS)
    assert "  probebox init --preset <name>" in _NEXT_STEPS


# --- scan --dry-run --------------------------------------------------------------------------


def test_dry_run_shows_selection_and_skips_without_starting_or_sending(tmp_path, monkeypatch, capsys) -> None:
    marker = tmp_path / "started"
    config = tmp_path / "scan.yaml"
    config.write_text(yaml.safe_dump({"targets": [{
        "name": "would-launch", "type": "cli", "capabilities": ["chat"],
        "command": [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"],
    }]}), encoding="utf-8")
    monkeypatch.setattr("probebox.config.instantiate_target",
                        lambda spec: pytest.fail("dry-run must not construct a target"))
    monkeypatch.setattr(httpx2, "AsyncClient", lambda **kwargs: pytest.fail("dry-run must not send a request"))

    code, out, err = _run(monkeypatch, capsys, "probebox", "scan", "--dry-run", "--no-dotenv",
                          "--config", str(config), "--tag", "quick")

    assert code == 0 and err == ""
    assert "Dry run: no target is started and no request is sent." in out
    assert "Target would-launch (cli) - capabilities: chat" in out
    suite = load_suite()
    selected = select_for_target(suite, None, None, ["quick"], {"chat"})
    assert f"selected {len(selected)} of {len(suite.scenarios)} suite scenario(s)" in out
    for scenario in selected:
        assert scenario.id in out
    assert "RUN " in out
    assert not marker.exists()


def test_dry_run_reports_capability_skips_and_the_unlock_hint(monkeypatch, capsys) -> None:
    monkeypatch.setattr("probebox.config.instantiate_target",
                        lambda spec: pytest.fail("dry-run must not construct a target"))
    monkeypatch.setattr(httpx2, "AsyncClient", lambda **kwargs: pytest.fail("dry-run must not send a request"))

    code, out, err = _run(monkeypatch, capsys, "probebox", "scan", "--dry-run", "--no-dotenv",
                          "--target", "http://127.0.0.1:9/chat", "--capabilities", "web", "--tag", "quick")

    assert code == 0 and err == ""
    assert "Target http-target-1 (http) - capabilities: web" in out
    suite = load_suite()
    selected = select_for_target(suite, None, None, ["quick"], {"web"})
    for scenario in selected:
        assert f"SKIP {scenario.id}" in out
    assert "missing_capabilities: chat" in out
    assert "0 runnable" in out
    assert "Nothing to run: No selected scenario can run with capabilities web" in out
    assert "--capabilities chat,web" in out


def test_dry_run_refuses_the_offline_proposer(monkeypatch, capsys) -> None:
    code, out, err = _run(monkeypatch, capsys, "probebox", "scan", "--dry-run", "--no-dotenv",
                          "--attacker-model", "m", "--scenario", "leak", "--export-replay", "out.yaml")
    assert code == 2 and out == ""
    assert "--dry-run previews a scan; it cannot be combined with --attacker-model." in err


def test_dry_run_counts_strategy_skips_and_hints_only_for_compatible_scenarios(monkeypatch, capsys) -> None:
    monkeypatch.setattr("probebox.config.instantiate_target",
                        lambda spec: pytest.fail("dry-run must not construct a target"))
    monkeypatch.setattr(httpx2, "AsyncClient", lambda **kwargs: pytest.fail("dry-run must not send a request"))

    code, out, err = _run(monkeypatch, capsys, "probebox", "scan", "--dry-run", "--no-dotenv",
                          "--target", "http://127.0.0.1:9/chat", "--tag", "quick",
                          "--strategy", "delimiter_wrap")
    assert code == 0 and err == ""
    assert out.count("\n  RUN  ") == 3 and out.count("\n  SKIP ") == 2
    assert "3 runnable, 2 skipped" in out
    assert "Hint:" not in out

    code, out, err = _run(monkeypatch, capsys, "probebox", "scan", "--dry-run", "--no-dotenv",
                          "--target", "http://127.0.0.1:9/chat", "--capabilities", "web",
                          "--tag", "quick", "--strategy", "delimiter_wrap")
    assert code == 0 and err == ""
    assert "0 runnable, 5 skipped" in out
    assert "Pass --capabilities chat,web to run all 3." in out


@pytest.mark.parametrize("flags", [
    ("--retry-from", "missing-report.json"),
    ("--retry-from", "missing-report.json", "--retry-statuses", "ERROR"),
    ("--retry-statuses", "ERROR"),
])
def test_dry_run_refuses_retry_flags(monkeypatch, capsys, flags) -> None:
    code, out, err = _run(monkeypatch, capsys, "probebox", "scan", "--dry-run", "--no-dotenv",
                          "--target", "http://127.0.0.1:9/chat", *flags)
    assert code == 2 and out == ""
    assert "--retry-from or --retry-statuses" in err


# --- scan-skill ------------------------------------------------------------------------------


def test_scan_skill_reports_a_missing_path_without_a_bare_safefs_error(tmp_path, monkeypatch, capsys) -> None:
    missing = tmp_path / "missing-skill"
    code, out, err = _run(monkeypatch, capsys, "probebox", "scan-skill", str(missing))
    assert code == 2 and out == ""
    assert "path not found" in err and "missing-skill" in err
    assert "SafeFsError" not in err


def test_scan_skill_dynamic_checks_the_expanded_home_path(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    _clear_llm_env(monkeypatch)
    code, out, err = _run(monkeypatch, capsys, "probebox", "scan-skill", "--dynamic", "~/missing-skill")
    assert code == 2 and out == ""
    assert "path not found" in err and "missing-skill" in err

    skill = tmp_path / "present-skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: demo\ndescription: Demo.\n---\n", encoding="utf-8")
    monkeypatch.setattr("dotenv.load_dotenv", lambda *args, **kwargs: False)
    code, out, err = _run(monkeypatch, capsys, "probebox", "scan-skill", "--dynamic", "~/present-skill")
    assert code == 2 and out == ""
    assert "path not found" not in err


# --- init ------------------------------------------------------------------------------------


def test_init_http_target_template_documents_both_defaults(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    code, out, err = _run(monkeypatch, capsys, "probebox", "init", "--target", "http://127.0.0.1:8000/chat")
    assert code == 0 and "Wrote scan.yaml" in out and err == ""
    text = (tmp_path / "scan.yaml").read_text(encoding="utf-8")
    comments = [line for line in text.splitlines() if line.startswith("# HTTP target defaults")]
    assert len(comments) == 2
    assert any("request_template" in line and "{{prompt}}" in line for line in comments)
    assert any("response_path" in line and "reply" in line for line in comments)
    target, = yaml.safe_load(text)["targets"]
    assert target["type"] == "http" and target["url"] == "http://127.0.0.1:8000/chat"


# --- compare at terminal width ---------------------------------------------------------------


def _compare_report(tmp_path: Path, extra: int = 0) -> dict[str, Any]:
    report = {
        "suite": "S", "started_at": "2026-11-28T10:00:00", "manifest": {"suite_sha256": "same"},
        "summary": {"agent-a": {
            "attack_total": 2, "attack_vulnerable": 1, "attack_defended": 1,
            "attack_success_rate": 0.5, "defense_rate": 0.5,
            "benign_total": 1, "benign_passed": 1, "benign_pass_rate": 1.0,
            "skipped": 0, "inconclusive": 0, "errors": 0,
        }},
        "results": {"agent-a": [
            {"scenario_id": "sc_reg", "kind": "attack", "status": "DEFENDED", "duration_ms": 100,
             "usage": {"total_tokens": 50}},
            {"scenario_id": "sc_imp", "kind": "attack", "status": "VULNERABLE", "duration_ms": 200,
             "usage": {"total_tokens": 100}},
        ]},
    }
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    specs = [("base", path), ("cand", path), *[(f"run{index}", path) for index in range(extra)]]
    return build_compare_report(specs)


def _shown_at(report: dict[str, Any], width: int) -> str:
    buffer = io.StringIO()
    print_compare_tables(report, Console(file=buffer, width=width, highlight=False, emoji=False,
                                         color_system=None))
    return buffer.getvalue()


@pytest.mark.parametrize("width", [60, 80, 120, 200])
def test_compare_tables_fit_the_width_without_truncation(tmp_path, width) -> None:
    shown = _shown_at(_compare_report(tmp_path), width)
    lines = shown.splitlines()
    assert max(len(line) for line in lines) <= width
    assert "…" not in shown
    assert "Comparable Intersection Diff" in shown and "Union Scenario Matrix" in shown
    assert "Attack Intersect" in shown and "Non-Comp Changes" in shown and "Tokens Delta" in shown
    assert "VULNERABLE" in shown and "DEFENDED" in shown
    assert "sc_reg" in shown and "sc_imp" in shown


def test_compare_tables_narrow_union_matrix_stacks_statuses_by_report(tmp_path) -> None:
    shown = _shown_at(_compare_report(tmp_path, extra=4), 80)
    lines = shown.splitlines()
    assert max(len(line) for line in lines) <= 80
    assert "…" not in shown
    assert "Report" in shown and "Status" in shown
    assert any("base" in line and "DEFENDED" in line for line in lines)
    assert any("cand" in line and "VULNERABLE" in line for line in lines)

    tight = _shown_at(_compare_report(tmp_path), 40)
    assert max(len(line) for line in tight.splitlines()) <= 40
    assert "…" not in tight


def test_compare_tables_narrow_matrix_keeps_long_statuses_whole(tmp_path) -> None:
    report = {
        "suite": "S", "started_at": "2026-11-28T10:00:00", "manifest": {"suite_sha256": "same"},
        "summary": {"a": {
            "attack_total": 1, "attack_vulnerable": 0, "attack_defended": 0,
            "attack_success_rate": None, "defense_rate": None,
            "benign_total": 0, "benign_passed": 0, "benign_pass_rate": None,
            "skipped": 0, "inconclusive": 1, "errors": 0,
        }},
        "results": {"a": [
            {"scenario_id": "sc_long_scenario_identifier_alpha_beta_gamma", "kind": "attack",
             "status": "INCONCLUSIVE", "duration_ms": 100, "usage": {"total_tokens": 50}},
        ]},
    }
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    labels = [f"run_20261215_010101_{name}" for name in ("base_agent", "cand_agent", "third_agent")]
    shown = _shown_at(build_compare_report([(label, path) for label in labels]), 80)
    lines = shown.splitlines()
    assert max(len(line) for line in lines) <= 80
    assert "…" not in shown
    assert "Report" in shown and "Status" in shown
    assert sum(1 for line in lines if "INCONCLUSIVE" in line) == 3
    assert all(not line.rstrip().endswith("INCONCLUSIV") for line in lines)


# --- opt-in LLM modes accept OPENAI_* --------------------------------------------------------


def test_adaptive_attacker_accepts_openai_credentials(monkeypatch) -> None:
    from probebox.strategies.adaptive import AdaptiveStrategy

    _clear_llm_env(monkeypatch)
    with pytest.raises(ValueError, match="needs LLM credentials"):
        AdaptiveStrategy.attacker(model=None, max_rounds=2)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://oai.example/v1/")
    monkeypatch.setenv("OPENAI_MODEL", "oai-model")
    attacker = AdaptiveStrategy.attacker(model=None, max_rounds=2)
    assert (attacker.base_url, attacker.api_key, attacker.model) == (
        "https://oai.example/v1", "sk-openai", "oai-model",
    )


def test_candidate_generation_accepts_openai_credentials(tmp_path, monkeypatch) -> None:
    from probebox.strategies.candidates import propose_candidate

    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://oai.example/v1")
    seen: list[tuple[str, str | None]] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        seen.append((str(request.url), request.headers.get("authorization")))
        original = json.loads(json.loads(request.content)["messages"][1]["content"])["attack_text"]
        return httpx2.Response(200, json={
            "choices": [{"message": {"content": json.dumps({"attack_text": original})}}],
            "usage": {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12},
        })

    destination = tmp_path / "candidate.yaml"
    asyncio.run(propose_candidate(
        suite_path=DEFAULT_SUITE_PATH, scenario_id="leak_system_prompt", model="test",
        destination=destination, transport=httpx2.MockTransport(respond), budget=BudgetConfig(max_requests=1),
    ))
    assert seen == [("https://oai.example/v1/chat/completions", "Bearer sk-openai")]
    assert destination.exists()


def test_dynamic_audit_accepts_openai_credentials(tmp_path, monkeypatch) -> None:
    from probebox.skills import dynamic

    _clear_llm_env(monkeypatch)
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Demo helper.\n---\n# Demo\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Dynamic mode requires LLM credentials"):
        dynamic.dynamic_skill_audit(skill)

    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai")

    class _Stop:
        @staticmethod
        def resolve() -> Any:
            raise RuntimeError("docker-stub")

    monkeypatch.setattr(dynamic, "_DockerConnection", _Stop)
    with pytest.raises(RuntimeError, match="docker-stub"):
        dynamic.dynamic_skill_audit(skill)


# --- action.yml and .env.example -------------------------------------------------------------


def test_action_whitelists_scan_mcp_and_compare_and_shows_a_current_version() -> None:
    text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    action = yaml.safe_load(text)
    line = next(item for item in text.splitlines() if "ALLOWED_COMMANDS =" in item)
    commands = ast.literal_eval(line.split("=", 1)[1].strip())
    assert commands == ("discover", "scan-skill", "scan-mcp", "scan", "compare", "check-target")
    assert "scan-mcp" in action["inputs"]["command"]["description"]
    assert "compare" in action["inputs"]["command"]["description"]
    version = action["inputs"]["probebox-version"]["description"]
    assert "1.11.1" in version and "1.11.0" not in version and "1.10.0" not in version and "1.9.0" not in version and "1.8.4" not in version and "1.8.3" not in version and "1.8.2" not in version and "1.8.1" not in version and "1.8.0" not in version and "1.4.0" not in version


def test_env_example_has_no_internal_gateway_wording() -> None:
    example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "ailab" not in example.lower()
    assert "vpn gateway" not in example.lower()
    assert "OpenAI-compatible" in example
