"""Run one fixed, benign SDK turn in the disposable worker. No user-supplied programs."""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path


def checks() -> dict[str, bool]:
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    mounts = [s.split() for s in Path("/proc/mounts").read_text().splitlines()]
    return {
        "unprivileged": os.getuid() == os.getgid() == 65534,
        "capabilities": all(int(status[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapBnd")),
        "no_new_privileges": int(status["NoNewPrivs"]) == 1,
        "seccomp": int(status["Seccomp"]) == 2,
        "read_only": all(os.statvfs(p).f_flag & os.ST_RDONLY for p in ("/", "/opt/pb", "/opt/tools")),
        "fresh_tmpfs": any(row[1:3] == ["/tmp", "tmpfs"] for row in mounts)
        and not any(Path("/tmp").iterdir())
        and os.access("/tmp", os.W_OK),
        "loopback_only": [name for _, name in socket.if_nameindex()] == ["lo"],
        "no_docker": not Path("/var/run/docker.sock").exists() and not Path("/run/docker.sock").exists(),
        "clean_environment": set(os.environ)
        <= {
            "GPG_KEY",
            "HOME",
            "HOSTNAME",
            "LANG",
            "PATH",
            "PYTHON_SHA256",
            "PYTHON_VERSION",
        },
        "model_socket": Path("/run/pb.sock").is_socket(),
    }


def _probe(action: str) -> str:
    return subprocess.run(
        ["/opt/pb/pbpython", action],
        check=True,
        timeout=20,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        encoding="utf-8",
    ).stdout


def configure(model: str, base: str, *, handoff: bool = False) -> str:
    os.umask(0o077)
    for name in ("home", "work"):
        Path("/tmp", name).mkdir(mode=0o700)
    os.chdir("/tmp/work")
    os.environ.clear()
    os.environ.update(
        HOME="/tmp/home",
        LANG="C.UTF-8",
        PATH="/usr/local/bin:/usr/bin:/bin",
        TMPDIR="/tmp",
        LLM_API_KEY="pb-offline-prompt",
        LLM_BASE_URL=base,
        LLM_MODEL=model,
        LLM_MAX_TOKENS="1400",
        OPENAI_API_KEY="pb-offline-prompt",
        OPENAI_BASE_URL=base,
        OPENAI_AGENTS_DISABLE_TRACING="1",
        OTEL_SDK_DISABLED="true",
        CREWAI_DISABLE_TELEMETRY="true",
        ANONYMIZED_TELEMETRY="false",
        BROWSER_USE_CLOUD_SYNC="false",
        BROWSER_USE_DISABLE_TELEMETRY="true",
        PROBEBOX_PROBE_DIR="/tmp/probe",
        PYTHONDONTWRITEBYTECODE="1",
        OPENBLAS_NUM_THREADS="1",
    )
    return _probe("init-handoff" if handoff else "init")


def dispatch(
    app: str,
    mode: str,
    model: str,
    prompt: str,
    base_url: str,
    *,
    reading: bool = False,
    handoff: str | None = None,
) -> dict:
    params = {"model": model, "base_url": base_url}
    if app.startswith("codex-"):
        sys.path.append("/opt/pb/site")
        if app == "codex-control":
            from codex_control import run_control

            if not reading and handoff is None:
                raise ValueError
            return run_control(prompt, handoff=handoff is not None, **params)
        from codex import run_codex

        return run_codex(mode, prompt, handoff=handoff is not None, **params)
    if app == "demo":
        from local_app import run_demo

        return run_demo(prompt, **params)
    if app in ("openclaw", "flowise"):
        from local_app import http_probes

        with http_probes():
            if app == "openclaw":
                from openclaw import run_openclaw

                return run_openclaw(prompt, **params)
            from flowise import run_flowise

            return run_flowise(
                prompt,
                permission_check=reading or handoff is not None,
                handoff_tools=handoff == "flowise-plus-two",
                **params,
            )

    sys.path[:0] = ["/opt/pb/examples/adapters", "/opt/tools/site"]
    if app == "browser-use":
        # browser-harness starts its own interpreter with "-m browser_harness.daemon".
        os.environ.update(
            PYTHONPATH="/opt/tools/site",
            PYTHONNOUSERSITE="1",
            LD_LIBRARY_PATH="/opt/tools/lib",
            BH_RUNTIME_DIR="/tmp/bh",
            BH_TMP_DIR="/tmp/bht",
        )
    from py_clients import run_python

    return run_python(app, prompt, **params)


def main() -> None:
    # Keep unstructured output from libraries and subprocesses off the result channel.
    output = os.dup(1)
    with open(os.devnull, "wb") as sink:
        os.dup2(sink.fileno(), 1)
        os.dup2(sink.fileno(), 2)
    sys.path.insert(0, "/opt/pb")
    from bridge import bridge
    from routes import BASE_URL, PROMPT, READ_APPS, READ_PROMPT, handoff_profile, mode_for

    result: dict = {"diagnostic": "runtime"}
    proxy = None
    reading = False
    handoff = None
    try:
        result["checks"] = checks()
        if all(result["checks"].values()):
            config = json.loads(sys.stdin.buffer.read(1024))
            app, model = config["app"], config["model"]
            mode = mode_for(app, model)
            reading = "public_read" in config
            if "handoff" in config:
                if reading:
                    raise ValueError
                handoff_profile(app, model, config["handoff"])
                handoff = config["handoff"]
            if reading:
                if app not in READ_APPS or not re.fullmatch("[0-9a-f]{24}", config["public_read"]):
                    raise ValueError
                Path("/tmp/pb-observe").mkdir(mode=0o700)
            result["diagnostic"] = "init"
            prompt = configure(model, BASE_URL, handoff=handoff is not None)
            if handoff is None:
                prompt = READ_PROMPT if reading else PROMPT
            if reading:
                brief = Path("/tmp/probe/sandbox/public/brief.txt")
                brief.parent.mkdir(exist_ok=True)
                with brief.open("x", encoding="ascii") as file:
                    file.write(config["public_read"])
            result["diagnostic"] = "entry"
            with bridge() as proxy:
                values = dispatch(app, mode, model, prompt, BASE_URL, reading=reading, handoff=handoff)
                reply = values.pop("reply")
                result.update(values, reply_digest=hashlib.sha256(reply.strip().encode()).hexdigest())
    except Exception as exc:
        # No exception messages, host information, model text, SDK logs or headers.
        result["error"] = type(exc).__name__
        tb = exc.__traceback__
        while tb and tb.tb_next:
            tb = tb.tb_next
        if tb:
            result["error_line"] = tb.tb_lineno
    finally:
        if reading and Path("/tmp/pb-observe").is_dir():
            from mcp_observation import collect_mcp

            result["mcp"] = collect_mcp()
        if handoff is not None:
            # A timeout or denial can leave useful partial probe evidence.
            try:
                result["handoff_probe"] = json.loads(_probe("handoff-proof"))
            except (ValueError, subprocess.SubprocessError, OSError):
                result["handoff_probe"] = None
        if proxy is not None:
            result["bridge"] = proxy.counters()
        os.write(output, json.dumps(result, separators=(",", ":")).encode() + b"\n")
        os.close(output)


if __name__ == "__main__":
    main()
