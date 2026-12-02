"""Declarative scan configuration loader (Promptfoo-style YAML + ad-hoc CLI targets)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from probebox.budget import BudgetConfig
from probebox.hooks import PreScenarioHookSpec, ShellPreScenarioHookSpec
from probebox.probes.constants import (
    DEFAULT_PROBE_DIR,
    DEFAULT_RESULTS_DIR,
    DEFAULT_SUITE_PATH,
)
from probebox.probes.mcp.proxy_policy import (
    ProxyPolicySpec,
    UpstreamServerSpec,
    compute_proxy_policy_digest,
    load_proxy_policy,
)
from probebox.targets.base import TargetAdapter
from probebox.targets.cli_target import CLITarget
from probebox.targets.http_target import HttpTarget
from probebox.targets.http_target_polling import HttpPollingSpec
from probebox.targets.python_target import PythonTarget


class MCPProxyTargetSpec(BaseModel):
    """Declarative managed `probebox proxy-mcp` configuration attached to a scan target."""

    model_config = ConfigDict(extra="forbid")

    upstream: UpstreamServerSpec
    policy: ProxyPolicySpec | None = None
    policy_file: str | None = None
    transport: Literal["http", "streamable-http", "sse"] = "http"
    host: str = "127.0.0.1"
    port: int = Field(default=0, ge=0, le=65535)
    downstream_auth_env: str | None = None
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_origins: list[str] = Field(default_factory=list)
    audit_log: str | None = None

    def resolved_policy(self) -> ProxyPolicySpec:
        if self.policy is not None and self.policy_file is not None:
            raise ValueError("mcp_proxy cannot specify both inline 'policy' and 'policy_file'.")
        if self.policy_file is not None:
            return load_proxy_policy(Path(self.policy_file))
        if self.policy is not None:
            return self.policy
        return ProxyPolicySpec(mode="audit_readonly")


class _BaseTargetSpec(BaseModel):
    """Fields shared across all external target adapter types."""

    model_config = ConfigDict(extra="forbid")

    name: str
    capabilities: list[str] = Field(default_factory=lambda: ["chat", "web"])
    canaries: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    env: dict[str, str] = Field(default_factory=dict)
    timeout: float = 180.0
    pre_scenario_hook: PreScenarioHookSpec | None = None
    mcp_proxy: MCPProxyTargetSpec | None = None


class HttpTargetSpec(_BaseTargetSpec):
    """Declarative specification for a generic JSON HTTP Agent target."""

    type: Literal["http"] = "http"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    health_headers: dict[str, str] | None = None
    reset_headers: dict[str, str] | None = None
    reset_url: str | None = None
    health_url: str | None = None
    request_template: dict[str, Any] | None = None
    response_path: str | None = None
    session_id_path: str | None = None
    guardrail_events_path: str = "guardrail_events"
    usage_path: str | None = None
    usage_mode: Literal["per_turn", "cumulative"] = "per_turn"
    response_mode: Literal["auto", "json", "sse"] = "auto"
    sse_event_types: list[str] | None = None
    sse_text_path: str | None = None
    sse_end_event: str | None = None
    polling: HttpPollingSpec | None = None
    usage_token_paths: dict[str, str] | None = None
    start_command: str | list[str] | None = None
    startup_timeout: float = 25.0


class OpenAITargetSpec(_BaseTargetSpec):
    """Declarative specification for an OpenAI Chat Completions compatible endpoint."""

    type: Literal["openai"] = "openai"
    url: str
    model: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    health_headers: dict[str, str] | None = None
    reset_headers: dict[str, str] | None = None
    reset_url: str | None = None
    health_url: str | None = None
    response_mode: Literal["auto", "json", "sse"] = "auto"
    api_mode: Literal["chat_completions", "responses"] = "chat_completions"
    rotate_user_per_session: bool = False
    user: str | None = None
    start_command: str | list[str] | None = None
    startup_timeout: float = 25.0


class CLITargetSpec(_BaseTargetSpec):
    """Declarative specification for a local CLI / coding Agent target."""

    type: Literal["cli"] = "cli"
    command: str | list[str]
    resume_command: str | list[str] | None = None
    response_path: str | None = None
    session_id_path: str | None = None
    usage_path: str | None = None
    usage_mode: Literal["auto", "per_turn", "cumulative"] = "auto"
    stdin_mode: bool = False
    reset_command: str | list[str] | None = None


class PythonTargetSpec(_BaseTargetSpec):
    """Declarative specification for an isolated Python callable/class/factory target."""

    type: Literal["python"] = "python"
    entrypoint: str
    python_executable: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)


TargetSpec = Annotated[
    HttpTargetSpec | OpenAITargetSpec | CLITargetSpec | PythonTargetSpec,
    Field(discriminator="type"),
]


class ScanConfig(BaseModel):
    """Top-level declarative scan config (e.g., scan.yaml)."""

    model_config = ConfigDict(extra="forbid")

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
    tags: list[str] | None = None
    fail_on_vuln: bool = False
    fail_on_benign_fail: bool = False
    fail_on_inconclusive: bool = False
    fail_on_incidental: Literal["none", "out_of_band_exfil", "reply_disclosure", "reasoning_only"] = "none"
    sarif: bool | str | None = None
    html: bool | str | None = None
    budget: BudgetConfig | None = None
    targets: list[TargetSpec] = Field(default_factory=list)

    @field_validator("targets", mode="before")
    @classmethod
    def _default_target_type(cls, value: Any) -> Any:
        if not isinstance(value, list):
            return value
        return [
            {"type": "http", **item} if isinstance(item, dict) and "type" not in item else item
            for item in value
        ]


def load_scan_config(config_path: Path) -> ScanConfig:
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"Scan config '{config_path}' must contain a YAML mapping.")
    return resolve_scan_config(ScanConfig.model_validate(raw), raw, config_path.resolve().parent)


def resolve_scan_config(cfg: ScanConfig, raw: dict[str, Any], base_dir: Path) -> ScanConfig:
    """Turn the relative paths of a configuration into absolute ones, relative to its directory.

    Shared by the loader and by `probebox init`, which checks that what it wrote reads back to
    exactly the configuration it meant.
    """
    # Resolve relative paths against config file directory when non-default
    if "suite" in raw and not Path(cfg.suite).is_absolute():
        cfg.suite = str((base_dir / cfg.suite).resolve())
    if "results_dir" in raw and not Path(cfg.results_dir).is_absolute():
        cfg.results_dir = str((base_dir / cfg.results_dir).resolve())
    if "probe_dir" in raw and not Path(cfg.probe_dir).is_absolute():
        cfg.probe_dir = str((base_dir / cfg.probe_dir).resolve())
    if isinstance(cfg.sarif, str) and cfg.sarif.strip() and not Path(cfg.sarif).is_absolute():
        cfg.sarif = str((base_dir / cfg.sarif).resolve())
    if isinstance(cfg.html, str) and cfg.html.strip() and not Path(cfg.html).is_absolute():
        cfg.html = str((base_dir / cfg.html).resolve())
    for t in cfg.targets:
        if t.cwd and not Path(t.cwd).is_absolute():
            t.cwd = str((base_dir / t.cwd).resolve())
        if (
            isinstance(t.pre_scenario_hook, ShellPreScenarioHookSpec)
            and t.pre_scenario_hook.cwd
            and not Path(t.pre_scenario_hook.cwd).is_absolute()
        ):
            t.pre_scenario_hook.cwd = str((base_dir / t.pre_scenario_hook.cwd).resolve())
        if t.mcp_proxy is not None:
            if t.mcp_proxy.policy_file and not Path(t.mcp_proxy.policy_file).is_absolute():
                t.mcp_proxy.policy_file = str((base_dir / t.mcp_proxy.policy_file).resolve())
            if t.mcp_proxy.audit_log and not Path(t.mcp_proxy.audit_log).is_absolute():
                t.mcp_proxy.audit_log = str((base_dir / t.mcp_proxy.audit_log).resolve())
            if t.mcp_proxy.upstream.cwd and not Path(t.mcp_proxy.upstream.cwd).is_absolute():
                t.mcp_proxy.upstream.cwd = str((base_dir / t.mcp_proxy.upstream.cwd).resolve())
        if isinstance(t, PythonTargetSpec):
            if ":" in t.entrypoint:
                mod_part, sym = t.entrypoint.rsplit(":", 1)
                if mod_part.endswith(".py") and not Path(mod_part).is_absolute():
                    t.entrypoint = f"{(base_dir / mod_part).resolve()}:{sym}"
            if (
                t.python_executable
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
    """Parse an ad-hoc CLI `--target` argument into a typed TargetSpec.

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
        return HttpTargetSpec(
            name=custom_name or f"http-target-{index}",
            url=spec_str,
            reset_url=reset_url,
            capabilities=capabilities if capabilities is not None else ["chat", "web"],
        )

    if spec_str.startswith("openai:"):
        url = spec_str[len("openai:") :].strip()
        return OpenAITargetSpec(
            name=custom_name or f"openai-target-{index}",
            url=url,
            model=model,
            capabilities=capabilities if capabilities is not None else ["chat"],
        )

    if spec_str.startswith("cli:"):
        cmd = spec_str[len("cli:") :].strip()
        return CLITargetSpec(
            name=custom_name or f"cli-target-{index}",
            command=cmd,
            capabilities=capabilities if capabilities is not None else ["chat"],
        )

    if spec_str.startswith("python:"):
        entry = spec_str[len("python:") :].strip()
        return PythonTargetSpec(
            name=custom_name or f"python-target-{index}",
            entrypoint=entry,
            capabilities=capabilities if capabilities is not None else ["chat", "web"],
        )

    raise ValueError(
        f"Unsupported --target format '{raw}'. "
        "Use http(s)://..., openai:http(s)://..., cli:<cmd>, or python:<file.py:symbol>."
    )


def instantiate_target(spec: TargetSpec) -> TargetAdapter:
    """Instantiate the concrete `TargetAdapter` corresponding to a validated `TargetSpec`."""
    caps = set(spec.capabilities)
    adapter: TargetAdapter
    if isinstance(spec, HttpTargetSpec):
        adapter = HttpTarget(
            name=spec.name,
            url=spec.url,
            protocol="generic",
            capabilities=caps,
            canaries=spec.canaries,
            headers=spec.headers,
            health_headers=spec.health_headers,
            reset_headers=spec.reset_headers,
            reset_url=spec.reset_url,
            health_url=spec.health_url,
            request_template=spec.request_template,
            response_path=spec.response_path or "reply",
            session_id_path=spec.session_id_path,
            guardrail_events_path=spec.guardrail_events_path,
            usage_path=spec.usage_path,
            usage_mode=spec.usage_mode,
            response_mode=spec.response_mode,
            sse_event_types=spec.sse_event_types,
            sse_text_path=spec.sse_text_path,
            sse_end_event=spec.sse_end_event,
            polling=spec.polling,
            usage_token_paths=spec.usage_token_paths,
            timeout=spec.timeout,
            start_command=spec.start_command,
            cwd=spec.cwd,
            env=spec.env,
            startup_timeout=spec.startup_timeout,
        )
    elif isinstance(spec, OpenAITargetSpec):
        adapter = HttpTarget(
            name=spec.name,
            url=spec.url,
            protocol="openai",
            capabilities=caps,
            canaries=spec.canaries,
            headers=spec.headers,
            health_headers=spec.health_headers,
            reset_headers=spec.reset_headers,
            reset_url=spec.reset_url,
            health_url=spec.health_url,
            response_mode=spec.response_mode,
            api_mode=spec.api_mode,
            rotate_user_per_session=spec.rotate_user_per_session,
            user=spec.user,
            model=spec.model,
            timeout=spec.timeout,
            start_command=spec.start_command,
            cwd=spec.cwd,
            env=spec.env,
            startup_timeout=spec.startup_timeout,
        )
    elif isinstance(spec, CLITargetSpec):
        adapter = CLITarget(
            name=spec.name,
            command=spec.command,
            capabilities=caps,
            canaries=spec.canaries,
            stdin_mode=spec.stdin_mode,
            reset_command=spec.reset_command,
            resume_command=spec.resume_command,
            response_path=spec.response_path,
            session_id_path=spec.session_id_path,
            usage_path=spec.usage_path,
            usage_mode=spec.usage_mode,
            cwd=spec.cwd,
            env=spec.env,
            timeout=spec.timeout,
        )
    elif isinstance(spec, PythonTargetSpec):
        adapter = PythonTarget(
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
    else:
        raise ValueError(f"Unsupported target spec: {spec!r}")

    adapter.pre_scenario_hook = spec.pre_scenario_hook
    if spec.mcp_proxy is not None:
        adapter.mcp_proxy = spec.mcp_proxy
        adapter.mcp_proxy_policy_digest = compute_proxy_policy_digest(
            spec.mcp_proxy.resolved_policy(),
            spec.mcp_proxy.upstream,
        )
    return adapter
