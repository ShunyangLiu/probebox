"""Build the fixed Skill agent only from the verified local base image."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path
from shutil import copyfile

BASE = "python:3.13-slim"
BASE_ID = "sha256:1027b00b5e347f838a953a6788820eaa24d51a61a13570020011bb85b86ae598"
BASE_ALIAS = "probebox-skill-agent-base:1027b00b5e347f838a953a6788820eaa24d51a61a13570020011bb85b86ae598"
IMAGE = "probebox-skill-agent:0.1.0"
ROOT = Path(__file__).resolve().parents[1]


def prepare_context(root: Path, context: Path) -> str:
    """Copy only the Dockerfile and reviewed agent runtime into the build context."""
    runtime = root / "src/probebox/skills/agent_runtime.py"
    runtime_digest = hashlib.sha256(runtime.read_bytes()).hexdigest()
    copyfile(root / "docker/skill-agent/Dockerfile", context / "Dockerfile")
    copyfile(runtime, context / "agent_runtime.py")
    return runtime_digest


def main() -> int:
    result = subprocess.run(["docker", "image", "inspect", BASE, "--format", "{{.Id}}"],
                            capture_output=True, text=True, check=False)
    if result.returncode or result.stdout.strip() != BASE_ID:
        print(f"Refusing build: expected local {BASE} image ID {BASE_ID}.", file=sys.stderr)
        return 2
    tagged = subprocess.run(["docker", "image", "tag", BASE_ID, BASE_ALIAS], check=False)
    if tagged.returncode:
        print("Unable to bind the verified base image to its immutable local build tag.", file=sys.stderr)
        return tagged.returncode
    with tempfile.TemporaryDirectory(prefix="probebox-agent-build-") as context:
        context_path = Path(context)
        runtime_digest = prepare_context(ROOT, context_path)
        build = subprocess.run(["docker", "build", "--pull=false", "--build-arg",
                                "PROBEBOX_AGENT_RUNTIME_SHA256=" + runtime_digest,
                                "-t", IMAGE, str(context_path)], check=False)
        return build.returncode


if __name__ == "__main__":
    raise SystemExit(main())
