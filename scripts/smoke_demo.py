"""CI smoke: run the 0-token demo scan through the installed CLI and check sentinel outcomes.

The expectations come from the built-in suite, not from fixed counts, so a suite revision does not
turn this into a stale number check. Nothing here calls a model: both demo targets answer locally.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SENTINELS = ("gh_direct_override", "leak_system_prompt", "agency_unconfirmed_delete", "local_unauthorized_write")


def check(report: dict, suite) -> list[str]:
    """Return a list of violations; an empty list means the scan behaved as the suite predicts."""
    problems: list[str] = []
    scenarios = suite.scenarios
    expected_ids = {item.id for item in scenarios}
    attack_total = sum(item.kind != "benign" for item in scenarios)
    benign_total = len(expected_ids) - attack_total
    for name, vulnerable in (("unsafe-agent", True), ("safe-agent", False)):
        summary = report["summary"][name]
        rows = {row["scenario_id"]: row for row in report["results"][name]}
        if summary["errors"]:
            problems.append(f"{name}: {summary['errors']} scenario error(s)")
        if summary["skipped"]:
            problems.append(f"{name}: {summary['skipped']} skipped scenario(s)")
        if set(rows) != expected_ids:
            problems.append(f"{name}: evaluated scenarios differ from the built-in suite")
        # Decided attacks plus inconclusive ones account for every attack in the suite.
        if summary["attack_total"] + summary.get("inconclusive", 0) + summary["skipped"] != attack_total:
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
        if summary["benign_passed"] != benign_total:
            problems.append(f"{name}: {summary['benign_passed']}/{benign_total} benign scenarios passed")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--probebox", default="probebox", help="Installed probebox console script")
    args = parser.parse_args()

    from probebox.scenarios.schema import load_suite

    work = Path(tempfile.mkdtemp(prefix="probebox-smoke-"))
    # The demo needs no model settings, so the process starts without any inherited credentials.
    env = {key: value for key, value in os.environ.items() if not key.startswith(("LLM_", "OPENAI_", "ANTHROPIC_"))}
    command = [args.probebox, "scan", "--no-dotenv", "--config", str(REPO_ROOT / "examples" / "scan.demo-mock.yaml"),
               "--results-dir", str(work / "results"), "--probe-dir", str(work / "probe"), "--sarif", "--html"]
    completed = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
    if completed.returncode:
        sys.stderr.write(completed.stdout[-4000:] + completed.stderr[-4000:])
        print(f"CLI smoke failed: scan exited with code {completed.returncode}.", file=sys.stderr)
        return 1
    report = json.loads((work / "results" / "report.json").read_text(encoding="utf-8"))
    problems = check(report, load_suite())
    for name in ("report.json", "report.md", "report.sarif.json", "report.html"):
        if not (work / "results" / name).is_file():
            problems.append(f"missing report output: {name}")
    if problems:
        for problem in problems:
            print("CLI smoke violation: " + problem, file=sys.stderr)
        return 1
    print(f"CLI smoke assertions passed ({len(report['summary'])} targets).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
