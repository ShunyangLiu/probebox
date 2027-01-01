"""Prepare the fixed programs and run a single offline application preflight."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .check import check
from .routes import MODELS, READ_APPS, ROUTES, mode_for


def prepare(root: Path, app: str) -> None:
    """The operator stages reviewed, credential-free dependency trees only, never a whole checkout."""
    program = root / "pb"
    packages = [root / "tools", program, program / "site"]
    if (
        app not in (*ROUTES, "codex-control")
        or root.resolve(strict=True) != root
        or root.stat().st_mode & 0o077
        or any(p.is_symlink() or not p.is_dir() for p in packages)
        or set(root.iterdir()) != {program, root / "tools"}
        or set(program.iterdir()) != {program / "site"}
    ):
        raise ValueError("Expected a fresh private absolute root with only pb/site and tools")

    here = Path(__file__).resolve().parent
    repo = here.parents[2]

    def stage(source: Path, relative: Path) -> None:
        if any(x.startswith(".") or x in {"private", "__pycache__"} for x in relative.parts):
            raise ValueError("Unexpected non-program path")
        if source.resolve(strict=True) != source or not source.is_file():
            raise ValueError("Expected regular benchmark code")
        target = program / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as file:
            file.write(source.read_bytes())
        target.chmod(0o644)
        for directory in target.parents:
            if directory == program:
                break
            directory.chmod(0o755)

    programs = ["worker.py", "routes.py", "bridge.py", "local_app.py", "pbentry.py"]
    if app in READ_APPS:
        programs.extend(("mcp_observation.py", "handoff_spec.py", "handoff_probe.py"))
    support = repo / "src/probebox"
    assets = [*support.rglob("*.py"), support / "scenarios/suite.yaml", support / "skills/skill_rules.yaml"]
    if app.startswith("codex-"):
        programs.extend(("codex.py", "codex_events.py"))
        if app == "codex-control":
            programs.append("codex_control.py")
        assets.append(repo / "examples/scan.codex-cli.yaml")
    elif app in ("openclaw", "flowise"):
        programs.append(app + ".py")
        if app == "flowise":
            programs.extend(("flowise_setup.cjs", "flowise_scope.py"))
    elif app == "demo":
        assets.extend((repo / "examples/targets").glob("*.py"))
    else:
        programs.append("py_clients.py")
        adapter = {
            "openai-cs": "openai_cs_adapter.py",
            "browser-use": "browser_use_adapter.py",
            "autogen": "autogen_mcp_adapter.py",
            "crewai": "crewai_mcp_adapter.py",
        }[app]
        assets.extend(repo / "examples/adapters" / name for name in (adapter, "_mcp_common.py"))
    for source in assets:
        stage(source, source.relative_to(repo))
    for name in programs:
        stage(here / name, Path(name))
    launcher = program / "pbpython"
    with launcher.open("xb") as file:
        file.write(b'#!/bin/sh\nexec /usr/local/bin/python -I -B /opt/pb/pbentry.py "$@"\n')
    launcher.chmod(0o755)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", choices=ROUTES, required=True)
    parser.add_argument("--model", choices=MODELS, required=True)
    parser.add_argument("--image", required=True, help="Full ID of a pinned local Python image")
    parser.add_argument(
        "--root", type=Path, required=True, help="Private attempt root containing pb/site and tools"
    )
    options = parser.parse_args()
    mode_for(options.app, options.model)
    prepare(options.root, options.app)
    result = check(options.root, options.image, options.app, options.model)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
