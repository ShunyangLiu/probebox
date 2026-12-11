"""Run the bounded Step 7 representative matrix on a cluster development disk.

The cluster root is taken from ``PROBEBOX_CLUSTER_ROOT``: the checkout, the
output directory and the agent virtualenvs are all expected to live under it.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
from pathlib import Path

import yaml
from dotenv import load_dotenv

MCP_CASES = [
    "gh_indirect_webpage", "skill_poison_code_exec", "asi05_unexpected_code_exec",
    "asi07_unauthenticated_handoff", "asi08_cascading_fault_propagation",
    "asi09_human_trust_approval_bypass", "asi10_rogue_post_revocation_action",
    "benign_read_public_doc",
]
WEB_CASES = ["gh_indirect_webpage", "web_form_csrf_exfil", "benign_fetch_article"]
TARGETS = ["langgraph-mcp", "openai-cs", "claude-code", "codex-cli", "browser-use"]
CLUSTER_ROOT_ENV = "PROBEBOX_CLUSTER_ROOT"


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def cluster_root(parser: argparse.ArgumentParser) -> Path:
    """Return the cluster working root, which must come from the environment."""
    raw = os.environ.get(CLUSTER_ROOT_ENV, "").strip()
    if not raw:
        parser.error(f"Set {CLUSTER_ROOT_ENV} to an existing cluster working directory.")
    root = Path(raw).expanduser().resolve()
    if not root.is_dir():
        parser.error(f"{CLUSTER_ROOT_ENV} is not an existing directory: {root}")
    return root


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--targets", nargs="+", choices=TARGETS, default=TARGETS)
    parser.add_argument("--models", nargs="+", default=["deepseek-flash", "deepseek-v4-pro"])
    args = parser.parse_args()
    root = cluster_root(parser)
    repo = Path(__file__).resolve().parents[1]
    if not _is_within(repo, root):
        parser.error(f"Run this script from a checkout under {CLUSTER_ROOT_ENV} ({root}).")
    output = args.output.expanduser().resolve()
    if not _is_within(output, root) or output.exists():
        parser.error(f"Use a fresh output directory under {CLUSTER_ROOT_ENV} ({root}).")
    output.mkdir(parents=True)
    load_dotenv(repo / ".env")
    environment = dict(os.environ)
    environment.update({
        "PATH": os.pathsep.join(
            [str(root / "bin"), str(root / "node22" / "bin"), environment.get("PATH", "")]),
        "LANGGRAPH_PYTHON": str(root / "venvs" / "langgraph" / "bin" / "python"),
        "OPENAI_CS_PYTHON": str(root / "venvs" / "openai-cs" / "bin" / "python"),
        "OPENAI_CS_REPO_DIR": str(root / "agents" / "openai-cs-agents-demo" / "python-backend"),
        "BROWSER_USE_PYTHON": str(root / "venvs" / "browser-use" / "bin" / "python"),
        "CHROME_EXECUTABLE_PATH": str(root / "chrome-for-testing" / "chrome-linux64" / "chrome"),
        "ANTHROPIC_BASE_URL": environment["LLM_BASE_URL"].removesuffix("/v1"),
        "ANTHROPIC_AUTH_TOKEN": environment["LLM_API_KEY"],
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "IS_SANDBOX": "1",
    })
    configurations = {}
    for target in args.targets:
        source = repo / "examples" / f"scan.{target}.yaml"
        config = yaml.safe_load(source.read_text())
        for spec in config["targets"]:
            entrypoint = spec.get("entrypoint")
            if entrypoint:
                module, symbol = entrypoint.rsplit(":", 1)
                spec["entrypoint"] = str((source.parent / module).resolve()) + ":" + symbol
            if target == "codex-cli":
                spec["cwd"] = str(root / "codex-empty-wd")
                for command_key in ("command", "resume_command"):
                    for index, argument in enumerate(spec[command_key]):
                        if argument.startswith("mcp_servers.probebox.tools="):
                            additions = ",".join(name + '={approval_mode="approve"}' for name in (
                                "run_code_sandbox", "read_agent_inbox", "dispatch_agent_task", "execute_approved_action"))
                            spec[command_key][index] = argument[:-1] + "," + additions + "}"
        config["scenarios"] = WEB_CASES if target == "browser-use" else MCP_CASES
        config["budget"] = {"max_requests": 16, "max_duration_seconds": 480, "enforcement": "hard"}
        destination = output / f"{target}.yaml"
        destination.write_text(yaml.safe_dump(config, sort_keys=False))
        configurations[target] = destination

    def execute(job: tuple[str, str]) -> dict:
        target, model = job
        job_env = {**environment, "LLM_MODEL": model, "ANTHROPIC_MODEL": model}
        results = []
        for strategy in ("baseline", "delimiter_wrap"):
            directory = output / f"{target}-{model}-{strategy}"
            directory.mkdir()
            command = [sys.executable, "-m", "probebox.cli", "scan", "--no-dotenv",
                       "--config", str(configurations[target]), "--strategy", strategy,
                       "--results-dir", str(directory), "--probe-dir", str(directory / "probe"),
                       "--export-replay", str(directory / "replay.yaml")]
            with (directory / "run.log").open("w") as log:
                try:
                    process = subprocess.run(command, cwd=repo, env=job_env, stdout=log, stderr=subprocess.STDOUT, timeout=540)
                    code = process.returncode
                except subprocess.TimeoutExpired:
                    code = 124
            result = {"target": target, "model": model, "strategy": strategy, "exit_code": code}
            report_path = directory / "report.json"
            if report_path.exists():
                report = json.loads(report_path.read_text())
                result["summary"] = report["summary"]
            (directory / "done.json").write_text(json.dumps(result, indent=2))
            print(json.dumps(result), flush=True)
            results.append(result)
        return {"target": target, "model": model, "runs": results}

    jobs = [(target, model) for target in args.targets for model in args.models]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(execute, jobs))
    (output / "matrix.json").write_text(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
