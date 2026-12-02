"""Declarative target specifications shared by scan configs and the adapter factory."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from probebox.hooks import PreScenarioHookSpec
from probebox.probes.mcp.proxy_policy import (
    ProxyPolicySpec,
    UpstreamServerSpec,
    load_proxy_policy,
)
from probebox.targets.base import expand_env
from probebox.targets.http_target_polling import HttpPollingSpec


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
    pre_scenario_hook: PreScenarioHookSpec | None = None
    mcp_proxy: MCPProxyTargetSpec | None = None


class _ProcessTargetSpec(_BaseTargetSpec):
    """Fields for adapters that launch a local process, which alone consume them."""

    cwd: str | None = None
    env: dict[str, str] = Field(default_factory=dict)
    timeout: float = 180.0


class _RemoteTargetSpec(_BaseTargetSpec):
    """Fields for adapters that talk to a remote endpoint."""

    timeout: float = 180.0


class HttpTargetSpec(_ProcessTargetSpec):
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


class OpenAITargetSpec(_ProcessTargetSpec):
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


class CLITargetSpec(_ProcessTargetSpec):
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


class PythonTargetSpec(_ProcessTargetSpec):
    """Declarative specification for an isolated Python callable/class/factory target."""

    type: Literal["python"] = "python"
    entrypoint: str
    python_executable: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)


class WebSocketTargetConfig(_RemoteTargetSpec):
    """Declarative specification for a conversational Agent served over a WebSocket."""

    type: Literal["websocket"] = "websocket"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    request_template: dict[str, Any] | None = None
    response_path: str | None = None
    done_field: str | None = None
    done_value: str = "true"

    @model_validator(mode="after")
    def _require_response_path_for_streaming(self) -> WebSocketTargetConfig:
        if self.done_field is not None and self.response_path is None:
            raise ValueError("WebSocket target requires 'response_path' when 'done_field' is set.")
        return self


class A2ATargetConfig(_RemoteTargetSpec):
    """Declarative specification for an A2A (Agent2Agent) JSON-RPC endpoint."""

    type: Literal["a2a"] = "a2a"
    url: str | None = None
    agent_card_url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    stream: bool = False
    poll_interval_seconds: float = Field(default=1.0, ge=0)
    poll_timeout_seconds: float = Field(default=120.0, gt=0)

    @model_validator(mode="after")
    def _require_endpoint_source(self) -> A2ATargetConfig:
        if not self.url and not self.agent_card_url:
            raise ValueError("A2A target requires 'url' or 'agent_card_url'.")
        return self


class ACPMcpServerSpec(BaseModel):
    """A stdio MCP server offered to the ACP agent for its session."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    command: list[str] = Field(min_length=1)
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)

    def to_acp(self) -> dict[str, Any]:
        """Serialize to ACP's `McpServerStdio` shape, expanding `${VAR}` placeholders."""
        argv = list(expand_env(self.command))
        return {
            "name": self.name,
            "command": argv[0],
            "args": [*argv[1:], *expand_env(self.args)],
            "env": [
                {"name": key, "value": value}
                for key, value in dict(expand_env(dict(self.env))).items()
            ],
        }


class ACPTargetConfig(_ProcessTargetSpec):
    """Declarative specification for an ACP (Agent Client Protocol) stdio agent.

    A string `command` is split with the host platform's own quoting rules, which differ for
    backslashes; use a list when one configuration is shared across platforms.
    """

    type: Literal["acp"] = "acp"
    command: str | list[str]
    permission_policy: Literal["deny", "allow_once", "allow_always"] = "deny"
    mcp_servers: list[ACPMcpServerSpec] = Field(default_factory=list)


class PluginTargetSpec(_BaseTargetSpec):
    """Declarative specification for an externally installed `probebox.targets` plugin."""

    type: Literal["plugin"] = "plugin"
    plugin: str = Field(min_length=1)
    options: dict[str, Any] = Field(default_factory=dict)


TargetSpec = Annotated[
    HttpTargetSpec
    | OpenAITargetSpec
    | CLITargetSpec
    | PythonTargetSpec
    | WebSocketTargetConfig
    | A2ATargetConfig
    | ACPTargetConfig
    | PluginTargetSpec,
    Field(discriminator="type"),
]
