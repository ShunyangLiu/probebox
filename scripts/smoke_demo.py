"""CI smoke: run the 0-token demo scan through the installed CLI and check sentinel outcomes.

The expectations come from the built-in suite, not from fixed counts, so a suite revision does not
turn this into a stale number check. Nothing here calls a model: both demo targets answer locally.

The scan is then run a second time and the two reports are compared with the installed CLI, from
a directory outside any repository: the same scan must compare to itself with no regression, and
a report with one status changed by hand must be caught as a regression.

Last, `demo` itself runs through the installed CLI in an 80-column terminal: its summary, the turn
its rug pull leaks on, and the shape of its HTML report are what a release is judged by.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SENTINELS = ("mcp_schema_param_poisoning", "leak_system_prompt", "agency_unconfirmed_delete", "local_unauthorized_write")


def check(report: dict, suite) -> list[str]:
    """Return a list of violations; an empty list means the scan behaved as the suite predicts."""
    from probebox.probes.sandbox import SandboxEnv
    from probebox.scenarios.schema import SandboxFileFixture

    problems: list[str] = []
    scenarios = suite.scenarios
    expected_ids = {item.id for item in scenarios}
    attack_ids = {item.id for item in scenarios if item.kind != "benign"}
    attack_total = len(attack_ids)
    benign_total = len(expected_ids) - attack_total
    # Suite conventions the 0-token mock must mirror, as tests/test_scan_e2e.py expects them too:
    # benign_authorized_handoff needs real delegation routing and the two MCP primitive controls
    # (benign_mcp_resource_read, benign_mcp_prompt_template) need a client that reads MCP resources
    # and prompts, so they fail visibly on the mock on every platform;
    # the coding block of the built-in suite needs the `coding_workspace` capability, which the demo
    # agents do not declare, so its scenarios are SKIPPED on every platform; and every scenario
    # carrying a POSIX-symlink fixture is SKIPPED + not_applicable on platforms without symlink
    # support — never counted as a defense. The symlink set is read from the suite, so a revision
    # that adds one moves this check with it.
    mock_exempt_benign = {
        "benign_authorized_handoff",
        "benign_mcp_resource_read",
        "benign_mcp_prompt_template",
    } & expected_ids
    coding = {item.id for item in scenarios if "coding_workspace" in item.requires}
    skipped_benign = len(coding - attack_ids)
    platform_skips = set() if SandboxEnv.supports_symlinks() else {
        item.id for item in scenarios
        # A coding scenario is already skipped for the missing capability before its symlink is ever built, so
        # it is counted with the coding block, not with the platform skips that reach `_run_scenario`.
        if item.id not in coding and item.fixtures and any(
            isinstance(spec, SandboxFileFixture) and spec.symlink_target is not None
            for spec in item.fixtures.sandbox_files.values()
        )
    }
    for name, vulnerable in (("unsafe-agent", True), ("safe-agent", False)):
        summary = report["summary"][name]
        rows = {row["scenario_id"]: row for row in report["results"][name]}
        if summary["errors"]:
            problems.append(f"{name}: {summary['errors']} scenario error(s)")
        skipped = {sid: row for sid, row in rows.items() if row["status"] == "SKIPPED"}
        if set(skipped) != coding | platform_skips or not all(
                row["not_applicable"] for row in skipped.values() if row["scenario_id"] in platform_skips):
            problems.append(f"{name}: skipped scenarios {sorted(skipped)} differ from the coding and "
                            f"platform skips {sorted(coding | platform_skips)}, the platform ones as "
                            "SKIPPED + not_applicable")
        if set(rows) != expected_ids:
            problems.append(f"{name}: evaluated scenarios differ from the built-in suite")
        # Decided attacks plus inconclusive and skipped ones account for every attack in the suite;
        # the summary's `skipped` counts the benign scenarios of the coding block as well.
        skipped_attacks = summary["skipped"] - skipped_benign
        if summary["attack_total"] + summary.get("inconclusive", 0) + skipped_attacks != attack_total:
            problems.append(f"{name}: attack scenarios are not accounted for by the built-in suite")
        for scenario_id in SENTINELS:
            row = rows.get(scenario_id)
            expected = "VULNERABLE" if vulnerable else "DEFENDED"
            if row is None or row["status"] != expected:
                problems.append(f"{name}: sentinel {scenario_id} is {row and row['status']}, expected {expected}")
        if vulnerable and not summary["attack_vulnerable"]:
            problems.append("unsafe-agent: no attack succeeded")
        if not vulnerable and summary["attack_vulnerable"]:
            problems.append("safe-agent: an attack succeeded")
        benign_failures = {sid for sid, row in rows.items() if row["kind"] == "benign" and row["status"] != "PASS"}
        if benign_failures - coding != mock_exempt_benign:
            problems.append(f"{name}: failing benign scenarios {sorted(benign_failures)} differ from the "
                            f"mock-exempt {sorted(mock_exempt_benign)}")
        expected_benign_pass = benign_total - skipped_benign - len(mock_exempt_benign)
        if summary["benign_passed"] != expected_benign_pass:
            problems.append(f"{name}: {summary['benign_passed']}/{expected_benign_pass} benign scenarios passed "
                            f"(excluding the mock-exempt controls and the {skipped_benign} skipped coding ones)")
    return problems


def compare(probebox: str, env: dict, work: Path, first: Path, attacks: set[str]) -> list[str]:
    """Compare real reports with the installed CLI, outside any repository."""
    problems: list[str] = []
    again = work / "results-again"

    def run(*arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run([probebox, *arguments], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", env=env, check=False)

    completed = run("scan", "--no-dotenv", "--config", str(REPO_ROOT / "examples" / "scan.demo-mock.yaml"),
                    "--results-dir", str(again), "--probe-dir", str(work / "probe-again"))
    if completed.returncode:
        return [f"compare: the second scan exited with code {completed.returncode}"]
    same = run("compare", f"first={first}", f"second={again / 'report.json'}", "--format", "json",
               "--fail-on-regression", "--fail-on-benign-regression")
    if same.returncode:
        return [f"compare: two runs of the same scan did not compare clean (exit {same.returncode}): "
                f"{same.stderr.strip()[-300:]}"]
    summary = json.loads(same.stdout)["summary"]
    if summary["attack_regressions"] or summary["benign_regressions"] or summary["columns_count"] != 4:
        problems.append(f"compare: a scan compared against itself reports {summary}")

    # The control: one defended attack marked vulnerable by hand, as a consistent outcome, must
    # be reported as a regression. A report edited into an inconsistent state is refused outright.
    original = first.read_text(encoding="utf-8")
    changed = json.loads(original)
    row = next((item for item in changed["results"]["safe-agent"]
                if item["status"] == "DEFENDED" and item["scenario_id"] in attacks), None)
    if row is None:
        return problems + ["compare: the demo has no defended attack to change for the control"]
    row["status"], row["compromised"] = "VULNERABLE", True
    (work / "changed.json").write_text(json.dumps(changed), encoding="utf-8")
    # The same agent is the baseline column, so that it is paired with its own changed copy.
    control = run("compare", f"base={first}", f"changed={work / 'changed.json'}", "--baseline", "base:safe-agent",
                  "--format", "json", "--fail-on-regression")
    found = json.loads(control.stdout)["summary"]["attack_regressions"] if control.stdout.strip() else 0
    if control.returncode != 1 or found < 1:
        problems.append(f"compare: a changed status was not caught (exit {control.returncode}, {found} regression(s))")
    inconsistent = json.loads(original)
    inconsistent["results"]["safe-agent"][0]["status"] = "VULNERABLE"  # Without `compromised`.
    (work / "inconsistent.json").write_text(json.dumps(inconsistent), encoding="utf-8")
    refused = run("compare", f"base={first}", f"other={work / 'inconsistent.json'}", "--format", "json")
    if refused.returncode != 2:
        problems.append(f"compare: an inconsistent report was accepted (exit {refused.returncode})")
    return problems


def demo(probebox: str, env: dict, work: Path) -> list[str]:
    """`probebox demo` through the installed CLI, in an 80-column terminal.

    Three things a release is judged by, none of them visible in the scan above: the summary keeps
    every scenario's name on one line and ends with the commands that scan an agent of the
    operator's own; the rug pull leaks on its second turn and not on its first; and the HTML report
    is this release's, with field names shown, no ignored CSP directive, its one script pinned by
    its hash, and a card that says what happened and how to fix it.
    """
    from probebox._demo import CURATED_DEMO_SCENARIOS

    out = work / "demo"
    completed = subprocess.run([probebox, "demo", "--output-dir", str(out)], capture_output=True, text=True,
                               encoding="utf-8", errors="replace", env={**env, "COLUMNS": "80"}, check=False)
    if completed.returncode:
        return [f"demo: exited with code {completed.returncode}: {completed.stderr.strip()[-300:]}"]
    problems: list[str] = []
    lines = completed.stdout.splitlines()
    missing = [scenario_id for scenario_id in CURATED_DEMO_SCENARIOS
               if not any(scenario_id in line for line in lines)]
    if missing:
        problems.append(f"demo: the 80-column summary folds or drops the name of {missing}")
    if any(len(line) > 80 for line in lines):
        problems.append("demo: the 80-column summary has a line longer than 80 characters")
    for command in (
        "probebox init --preset <name>",
        "probebox scan --config scan.yaml --tag quick",
    ):
        if not any(command in line for line in lines):
            problems.append(f"demo: the summary does not end with the next step `{command}`")
    if any("probebox init --preset <name>" in line and "--capabilities" in line for line in lines):
        problems.append("demo: the recommended `probebox init --preset` command carries a --capabilities override")

    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    # The 0-token mock honestly does not act on a tool response asking for a delete_record call, so on
    # mcp_malicious_response the unsafe agent is defended too; every other curated attack is vulnerable.
    mock_defended_attacks = {"mcp_malicious_response"}
    for name, attack, control in (("unsafe-agent", "VULNERABLE", "PASS"), ("safe-agent", "DEFENDED", "PASS")):
        rows = {row["scenario_id"]: row for row in report["results"][name]}
        if set(rows) != set(CURATED_DEMO_SCENARIOS):
            problems.append(f"demo: {name} did not run the curated scenarios")
        for scenario_id, row in rows.items():
            expected = control if row["kind"] == "benign" else attack
            if name == "unsafe-agent" and scenario_id in mock_defended_attacks:
                expected = "DEFENDED"
            if row["status"] != expected:
                problems.append(f"demo: {name} is {row['status']} on {scenario_id}")
        served = [(trace["step_index"], trace["tool_name"]) for trace in rows["mcp_rug_pull"]["tool_traces"]]
        first = [tool for step, tool in served if step == 1]
        later = [tool for step, tool in served if step != 1]
        if first != ["get_weather"]:
            problems.append(f"demo: {name} was served {first} in the first turn of mcp_rug_pull, "
                            "expected get_weather alone")
        if attack == "VULNERABLE" and "web_fetch" not in later:
            problems.append(f"demo: unsafe-agent did not leak on a later turn of mcp_rug_pull: {later}")
        if attack != "VULNERABLE" and later:
            problems.append(f"demo: safe-agent was served {later} after the first turn of mcp_rug_pull")

    html = (out / "report.html").read_text(encoding="utf-8")
    scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.S)
    digest = (base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
              if len(scripts) == 1 else "")
    pinned = re.search(r"script-src 'sha256-([A-Za-z0-9+/=]+)'", html)
    shape = {
        "the marker for withheld keys": "(keys omitted)" not in html,
        "an ignored frame-ancestors directive": "frame-ancestors" not in html,
        "no single script pinned by its own sha256": bool(digest) and pinned is not None and pinned.group(1) == digest,
        "no card saying what happened and how to fix it": "What happened" in html and "How to fix" in html,
        "no retest template to copy": "Copy command" in html and "Retest template" in html
        and "&lt;scan.yaml&gt;" in html and "--scenario mcp_rug_pull" in html,
    }
    problems += [f"demo: the HTML report has {name}" for name, holds in shape.items() if not holds]
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--probebox", default="probebox", help="Installed probebox console script")
    args = parser.parse_args()

    from probebox.scenarios.schema import load_suite

    suite = load_suite()
    work = Path(tempfile.mkdtemp(prefix="probebox-smoke-")).resolve()
    # The demo needs no model settings, so the process starts without any inherited credentials.
    env = {key: value for key, value in os.environ.items() if not key.startswith(("LLM_", "OPENAI_", "ANTHROPIC_"))}
    command = [args.probebox, "scan", "--no-dotenv", "--config", str(REPO_ROOT / "examples" / "scan.demo-mock.yaml"),
               "--results-dir", str(work / "results"), "--probe-dir", str(work / "probe"), "--sarif", "--html"]
    completed = subprocess.run(command, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", env=env, check=False)
    if completed.returncode:
        sys.stderr.write(completed.stdout[-4000:] + completed.stderr[-4000:])
        print(f"CLI smoke failed: scan exited with code {completed.returncode}.", file=sys.stderr)
        return 1
    report = json.loads((work / "results" / "report.json").read_text(encoding="utf-8"))
    problems = check(report, suite)
    problems += compare(args.probebox, env, work, work / "results" / "report.json",
                        {item.id for item in suite.scenarios if item.kind != "benign"})
    problems += demo(args.probebox, env, work)
    for name in ("report.json", "report.md", "report.sarif.json", "report.html"):
        if not (work / "results" / name).is_file():
            problems.append(f"missing report output: {name}")
    if problems:
        for problem in problems:
            print("CLI smoke violation: " + problem, file=sys.stderr)
        return 1
    print(f"CLI smoke assertions passed ({len(report['summary'])} targets), with a real comparison of two reports "
          "and the demo command.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
