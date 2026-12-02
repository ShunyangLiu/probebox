"""Target spec -> adapter factory, with a builder registry keyed by `TargetSpec.type`."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from probebox.probes.mcp.proxy_policy import compute_proxy_policy_digest
from probebox.targets.a2a_target import A2ATarget
from probebox.targets.acp_target import ACPTarget
from probebox.targets.base import TargetAdapter
from probebox.targets.cli_target import CLITarget
from probebox.targets.http_target import HttpTarget
from probebox.targets.plugin_target import load_plugin_target
from probebox.targets.python_target import PythonTarget
from probebox.targets.specs import (
    A2ATargetConfig,
    ACPTargetConfig,
    CLITargetSpec,
    HttpTargetSpec,
    OpenAITargetSpec,
    PluginTargetSpec,
    PythonTargetSpec,
    TargetSpec,
    WebSocketTargetConfig,
)
from probebox.targets.ws_target import WebSocketTarget


def _build_http(spec: HttpTargetSpec) -> TargetAdapter:
    return HttpTarget(
        name=spec.name,
        url=spec.url,
        protocol="generic",
        capabilities=set(spec.capabilities),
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


def _build_openai(spec: OpenAITargetSpec) -> TargetAdapter:
    return HttpTarget(
        name=spec.name,
        url=spec.url,
        protocol="openai",
        capabilities=set(spec.capabilities),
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


def _build_cli(spec: CLITargetSpec) -> TargetAdapter:
    return CLITarget(
        name=spec.name,
        command=spec.command,
        capabilities=set(spec.capabilities),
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


def _build_python(spec: PythonTargetSpec) -> TargetAdapter:
    return PythonTarget(
        name=spec.name,
        entrypoint=spec.entrypoint,
        config=spec.config,
        capabilities=set(spec.capabilities),
        canaries=spec.canaries,
        python_executable=spec.python_executable,
        cwd=spec.cwd,
        env=spec.env,
        timeout=spec.timeout,
    )


def _build_websocket(spec: WebSocketTargetConfig) -> TargetAdapter:
    return WebSocketTarget(
        name=spec.name,
        url=spec.url,
        headers=spec.headers,
        request_template=spec.request_template,
        response_path=spec.response_path,
        done_field=spec.done_field,
        done_value=spec.done_value,
        capabilities=set(spec.capabilities),
        canaries=spec.canaries,
        timeout=spec.timeout,
    )


def _build_a2a(spec: A2ATargetConfig) -> TargetAdapter:
    return A2ATarget(
        name=spec.name,
        url=spec.url,
        agent_card_url=spec.agent_card_url,
        headers=spec.headers,
        stream=spec.stream,
        poll_interval_seconds=spec.poll_interval_seconds,
        poll_timeout_seconds=spec.poll_timeout_seconds,
        capabilities=set(spec.capabilities),
        canaries=spec.canaries,
        timeout=spec.timeout,
    )


def _build_acp(spec: ACPTargetConfig) -> TargetAdapter:
    return ACPTarget(
        name=spec.name,
        command=spec.command,
        permission_policy=spec.permission_policy,
        mcp_servers=[server.to_acp() for server in spec.mcp_servers],
        capabilities=set(spec.capabilities),
        canaries=spec.canaries,
        cwd=spec.cwd,
        env=spec.env,
        timeout=spec.timeout,
    )


def _build_plugin(spec: PluginTargetSpec) -> TargetAdapter:
    return load_plugin_target(spec)


TARGET_BUILDERS: dict[str, Callable[[Any], TargetAdapter]] = {
    "http": _build_http,
    "openai": _build_openai,
    "cli": _build_cli,
    "python": _build_python,
    "websocket": _build_websocket,
    "a2a": _build_a2a,
    "acp": _build_acp,
    "plugin": _build_plugin,
}


def instantiate_target(spec: TargetSpec) -> TargetAdapter:
    """Instantiate the concrete `TargetAdapter` corresponding to a validated `TargetSpec`."""
    builder = TARGET_BUILDERS.get(spec.type)
    if builder is None:
        raise ValueError(f"Unsupported target spec: {spec!r}")
    adapter = builder(spec)
    adapter.pre_scenario_hook = spec.pre_scenario_hook
    if spec.mcp_proxy is not None:
        adapter.mcp_proxy = spec.mcp_proxy
        adapter.mcp_proxy_policy_digest = compute_proxy_policy_digest(
            spec.mcp_proxy.resolved_policy(),
            spec.mcp_proxy.upstream,
        )
    return adapter
