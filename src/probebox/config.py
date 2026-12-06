"""Declarative scan configuration loader (Promptfoo-style YAML + ad-hoc CLI targets).

Target specs live in `probebox.targets.specs` and the spec -> adapter factory in
`probebox.targets.factory`; everything they expose is re-exported here so existing
`from probebox.config import ...` call sites keep working unchanged.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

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
from probebox.targets.acp_target import resolve_acp_cwd
from probebox.targets.base import TargetAdapter
from probebox.targets.cli_target import CLITarget
from probebox.targets.factory import instantiate_target
from probebox.targets.http_target import HttpTarget
from probebox.targets.http_target_polling import HttpPollingSpec
from probebox.targets.python_target import PythonTarget
from probebox.targets.specs import (
    A2ATargetConfig,
    ACPMcpServerSpec,
    ACPTargetConfig,
    CLITargetSpec,
    HttpTargetSpec,
    MCPProxyTargetSpec,
    OpenAITargetSpec,
    PluginTargetSpec,
    PythonTargetSpec,
    TargetSpec,
    WebSocketTargetConfig,
    _BaseTargetSpec,
)

__all__ = [
    "A2ATargetConfig",
    "ACPMcpServerSpec",
    "ACPTargetConfig",
    "AdaptiveConfig",
    "BudgetConfig",
    "CLITarget",
    "CLITargetSpec",
    "HttpPollingSpec",
    "HttpTarget",
    "HttpTargetSpec",
    "MCPProxyTargetSpec",
    "OpenAITargetSpec",
    "PluginTargetSpec",
    "PreScenarioHookSpec",
    "ProxyPolicySpec",
    "PythonTarget",
    "PythonTargetSpec",
    "ScanConfig",
    "ShellPreScenarioHookSpec",
    "TargetAdapter",
    "TargetSpec",
    "UpstreamServerSpec",
    "WebSocketTargetConfig",
    "_BaseTargetSpec",
    "compute_proxy_policy_digest",
    "instantiate_target",
    "load_proxy_policy",
    "load_scan_config",
    "parse_cli_target",
    "resolve_scan_config",
]


class AdaptiveConfig(BaseModel):
    """The live adaptive attacker as `scan.yaml` declares it. Absent means off: it is opted into."""

    model_config = ConfigDict(extra="forbid")

    model: str | None = None  # defaults to LLM_MODEL
    max_rounds: int = Field(default=4, ge=1, le=12)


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
    adaptive: AdaptiveConfig | None = None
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
        if isinstance(t, ACPTargetConfig):
            t.cwd = resolve_acp_cwd(t.cwd, base_dir)
        elif getattr(t, "cwd", None) and not Path(t.cwd).is_absolute():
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
      - `acp:/path/to/agent --stdio`
    """
    custom_name: str | None = None
    spec_str = raw.strip()
    if "=" in spec_str and not spec_str.startswith(
        ("http://", "https://", "openai:", "cli:", "python:", "acp:")
    ):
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

    if spec_str.startswith("acp:"):
        cmd = spec_str[len("acp:") :].strip()
        return ACPTargetConfig(
            name=custom_name or f"acp-target-{index}",
            command=cmd,
            capabilities=capabilities if capabilities is not None else ["chat"],
        )

    raise ValueError(
        f"Unsupported --target format '{raw}'. "
        "Use http(s)://..., openai:http(s)://..., cli:<cmd>, python:<file.py:symbol>, "
        "or acp:<cmd>."
    )
