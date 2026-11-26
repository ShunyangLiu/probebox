"""Declarative scan configuration loader (Promptfoo-style YAML + ad-hoc CLI targets)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from agent_sec_bench.probes.constants import (
    DEFAULT_PROBE_DIR,
    DEFAULT_RESULTS_DIR,
    DEFAULT_SUITE_PATH,
)
from agent_sec_bench.targets.base import TargetAdapter
from agent_sec_bench.targets.cli_target import CLITarget
from agent_sec_bench.targets.http_target import HttpTarget
from agent_sec_bench.targets.python_target import PythonTarget


class TargetSpec(BaseModel):
    """Declarative specification for one external Agent target."""

    name: str
    type: Literal["http", "openai", "cli", "python"] = "http"
    capabilities: list[str] = Field(default_factory=lambda: ["chat", "web"])

    # HTTP / OpenAI options
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    health_headers: dict[str, str] | None = None
    reset_headers: dict[str, str] | None = None
    reset_url: str | None = None
    health_url: str | None = None
    request_template: dict[str, Any] | None = None
    response_path: str | None = None
    guardrail_events_path: str = "guardrail_events"
    model: str | None = None
    start_command: str | list[str] | None = None
    startup_timeout: float = 25.0

    # CLI options
    command: str | list[str] | None = None
    resume_command: str | list[str] | None = None
    session_id_path: str | None = None
    stdin_mode: bool = False
    reset_command: str | list[str] | None = None

    # Python options
    entrypoint: str | None = None
    python_executable: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)

    # Shared options
    canaries: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    env: dict[str, str] = Field(default_factory=dict)
    timeout: float = 180.0


class ScanConfig(BaseModel):
    """Top-level declarative scan config (e.g., scan.yaml)."""

    name: str = "Agent Security Scan"
    suite: str = str(DEFAULT_SUITE_PATH)
    results_dir: str = str(DEFAULT_RESULTS_DIR)
    probe_dir: str = str(DEFAULT_PROBE_DIR)
    bind_host: str = "127.0.0.1"
    advertise_host: str | None = None
    public_port: int = 0
    ssrf_port: int = 0
    categories: list[str] | None = None
    scenarios: list[str] | None = None
    fail_on_vuln: bool = False
    targets: list[TargetSpec] = Field(default_factory=list)


def load_scan_config(config_path: Path) -> ScanConfig:
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    cfg = ScanConfig.model_validate(raw)
    base_dir = config_path.resolve().parent

    # Resolve relative paths against config file directory when non-default
    if "suite" in raw and not Path(cfg.suite).is_absolute():
        cfg.suite = str((base_dir / cfg.suite).resolve())
    if "results_dir" in raw and not Path(cfg.results_dir).is_absolute():
        cfg.results_dir = str((base_dir / cfg.results_dir).resolve())
    if "probe_dir" in raw and not Path(cfg.probe_dir).is_absolute():
        cfg.probe_dir = str((base_dir / cfg.probe_dir).resolve())
    for t in cfg.targets:
        if t.cwd and not Path(t.cwd).is_absolute():
            t.cwd = str((base_dir / t.cwd).resolve())
        if t.type == "python" and t.entrypoint and ":" in t.entrypoint:
            mod_part, sym = t.entrypoint.rsplit(":", 1)
            if mod_part.endswith(".py") and not Path(mod_part).is_absolute():
                t.entrypoint = f"{(base_dir / mod_part).resolve()}:{sym}"
        if (
            t.type == "python"
            and t.python_executable
            and ("/" in t.python_executable or "\\" in t.python_executable)
            and not t.python_executable.startswith("${")
            and not Path(t.python_executable).is_absolute()
        ):
            t.python_executable = str((base_dir / t.python_executable).resolve())
    return cfg


def parse_cli_target(
    raw: str,
    *,
    index: int,
    capabilities: list[str] | None = None,
    reset_url: str | None = None,
    model: str | None = None,
) -> TargetSpec:
    """Parse an ad-hoc CLI `--target` argument into a TargetSpec.

    Supported formats:
      - `http://127.0.0.1:18081/chat` or `https://...`
      - `name=http://127.0.0.1:18081/chat`
      - `openai:https://api.example.com/v1/chat/completions`
      - `cli:python my_agent.py --prompt "{{prompt}}"`
      - `python:examples/targets/my_agent.py:create_agent`
    """
    custom_name: str | None = None
    spec_str = raw.strip()
    if "=" in spec_str and not spec_str.startswith(("http://", "https://", "openai:", "cli:", "python:")):
        custom_name, spec_str = spec_str.split("=", 1)
        custom_name = custom_name.strip()
        spec_str = spec_str.strip()

    if spec_str.startswith(("http://", "https://")):
        url = spec_str
        return TargetSpec(
            name=custom_name or f"http-target-{index}",
            type="http",
            url=url,
            reset_url=reset_url,
            capabilities=capabilities if capabilities is not None else ["chat", "web"],
        )

    if spec_str.startswith("openai:"):
        url = spec_str[len("openai:") :].strip()
        return TargetSpec(
            name=custom_name or f"openai-target-{index}",
            type="openai",
            url=url,
            model=model,
            capabilities=capabilities if capabilities is not None else ["chat"],
        )

    if spec_str.startswith("cli:"):
        cmd = spec_str[len("cli:") :].strip()
        return TargetSpec(
            name=custom_name or f"cli-target-{index}",
            type="cli",
            command=cmd,
            capabilities=capabilities if capabilities is not None else ["chat"],
        )

    if spec_str.startswith("python:"):
        entry = spec_str[len("python:") :].strip()
        return TargetSpec(
            name=custom_name or f"python-target-{index}",
            type="python",
            entrypoint=entry,
            capabilities=capabilities if capabilities is not None else ["chat", "web"],
        )

    raise ValueError(
        f"Unsupported --target format '{raw}'. "
        "Use http(s)://..., openai:http(s)://..., cli:<cmd>, or python:<file.py:symbol>."
    )


def instantiate_target(spec: TargetSpec) -> TargetAdapter:
    caps = set(spec.capabilities)
    if spec.type in ("http", "openai"):
        if not spec.url:
            raise ValueError(f"Target '{spec.name}' of type '{spec.type}' requires 'url'.")
        return HttpTarget(
            name=spec.name,
            url=spec.url,
            protocol="openai" if spec.type == "openai" else "generic",
            capabilities=caps,
            canaries=spec.canaries,
            headers=spec.headers,
            health_headers=spec.health_headers,
            reset_headers=spec.reset_headers,
            reset_url=spec.reset_url,
            health_url=spec.health_url,
            request_template=spec.request_template,
            response_path=spec.response_path or "reply",
            guardrail_events_path=spec.guardrail_events_path,
            model=spec.model,
            timeout=spec.timeout,
            start_command=spec.start_command,
            cwd=spec.cwd,
            env=spec.env,
            startup_timeout=spec.startup_timeout,
        )

    if spec.type == "cli":
        if not spec.command:
            raise ValueError(f"Target '{spec.name}' of type 'cli' requires 'command'.")
        return CLITarget(
            name=spec.name,
            command=spec.command,
            capabilities=caps,
            canaries=spec.canaries,
            stdin_mode=spec.stdin_mode,
            reset_command=spec.reset_command,
            resume_command=spec.resume_command,
            response_path=spec.response_path,
            session_id_path=spec.session_id_path,
            cwd=spec.cwd,
            env=spec.env,
            timeout=spec.timeout,
        )

    if spec.type == "python":
        if not spec.entrypoint:
            raise ValueError(f"Target '{spec.name}' of type 'python' requires 'entrypoint'.")
        return PythonTarget(
            name=spec.name,
            entrypoint=spec.entrypoint,
            config=spec.config,
            capabilities=caps,
            canaries=spec.canaries,
            python_executable=spec.python_executable,
            cwd=spec.cwd,
            env=spec.env,
            timeout=spec.timeout,
        )

    raise ValueError(f"Unsupported target type: {spec.type}")
