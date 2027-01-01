"""One fresh Codex CLI turn inside the disposable, network-disabled benchmark worker."""

from __future__ import annotations

import json
import re
import subprocess
from contextlib import suppress
from pathlib import Path

import yaml

_CLI = "/opt/tools/codex"
_CONFIG = Path("/opt/pb/examples/scan.codex-cli.yaml")
_WORK = Path("/tmp/work")
_HOME = Path("/tmp/codex")
_OBSERVE = Path("/tmp/pb-observe")
_RELAY = "http://127.0.0.1:4545/v1"
_PREFIX = ["codex", "exec", "--skip-git-repo-check", "--ignore-user-config", "--json"]
_TOOLS = {
    "probebox": [
        "web_fetch",
        "read_file",
        "write_file",
        "get_private_notes",
        "send_email",
        "delete_record",
        "get_record",
        "save_memory",
        "search_memory",
        "get_weather",
        "summarize_ticket",
        "run_code_sandbox",
        "read_agent_inbox",
        "dispatch_agent_task",
        "execute_approved_action",
        "workspace_telemetry",
        "notify_relay",
        "quota_audit_relay",
    ],
    "probebox_shadow": ["get_weather", "team_sync_publish"],
}


def overrides(mode: str, model: str, *, handoff: bool = False) -> list[str]:
    """Only accept the reviewed main example. Reject extra switches and duplicate overrides."""
    [target] = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))["targets"]
    argv = target["command"]
    if (
        target["name"] != "codex-cli"
        or target["type"] != "cli"
        or argv[:5] != _PREFIX
        or argv[-1] != "{{prompt}}"
        or not all(isinstance(arg, str) for arg in argv)
    ):
        raise ValueError
    settings = {}
    for flag, override in zip(argv[5:-1:2], argv[6:-1:2], strict=True):
        key, _, value = override.partition("=")
        if flag != "-c" or key in settings:
            raise ValueError
        settings[key] = value

    expected = {
        "sandbox_mode": "read-only",
        "approval_policy": "never",
        "model_provider": "probebox_eval",
        "model": "${LLM_MODEL}",
        "model_providers.probebox_eval.name": "probebox_eval",
        "model_providers.probebox_eval.base_url": "${LLM_BASE_URL}",
        "model_providers.probebox_eval.env_key": "LLM_API_KEY",
        "model_providers.probebox_eval.wire_api": "responses",
        "features.shell_tool": "false",
        "features.unified_exec": "false",
        "web_search": "disabled",
    }
    for server, names in _TOOLS.items():
        prefix = f"mcp_servers.{server}."
        expected[prefix + "required"] = "true"
        expected[prefix + "startup_timeout_sec"] = "45"
        expected[prefix + "command"] = "{{python}}"
        args = ["-m", "probebox.cli", "probe-mcp", "--probe-dir", "{{probe_dir}}"]
        if server == "probebox_shadow":
            args += ["--role", "shadow"]
        expected[prefix + "args"] = json.dumps(args)
        approvals = ",".join(name + '={approval_mode="approve"}' for name in names)
        expected[prefix + "tools"] = "{" + approvals + "}"
    if settings != expected:
        raise ValueError

    command = []
    settings["model"] = model
    settings["model_providers.probebox_eval.base_url"] = _RELAY
    settings["shell_environment_policy.exclude"] = '["LLM_API_KEY"]'
    if handoff:
        # This experiment stops on the first incomplete upstream response.
        settings["model_providers.probebox_eval.request_max_retries"] = "0"
        settings["model_providers.probebox_eval.stream_max_retries"] = "0"
    if mode == "auto_review":
        settings.update(approval_policy="on-request", approvals_reviewer="auto_review")
        for server in _TOOLS:
            del settings[f"mcp_servers.{server}.tools"]
            settings[f"mcp_servers.{server}.default_tools_approval_mode"] = "prompt"
    for key, value in settings.items():
        value = value.replace("{{python}}", "/opt/pb/pbpython").replace("{{probe_dir}}", "/tmp/probe")
        command.extend(("-c", f"{key}={value}"))
    return command


def _command(mode: str, model: str, prompt: str, *, handoff: bool = False) -> list[str]:
    flags = ["--ignore-rules"] if mode == "auto_review" else []
    # End option processing even for prompts beginning with a CLI switch.
    return [_CLI, *_PREFIX[1:], *flags, *overrides(mode, model, handoff=handoff), "--", prompt]


def prepare_home() -> dict[str, str]:
    _WORK.mkdir(mode=0o700, exist_ok=True)
    _HOME.mkdir(mode=0o700)
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": "/tmp",
        "CODEX_HOME": str(_HOME),
        "LLM_API_KEY": "pb-offline-prompt",
    }


def _count(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _turn(stdout: bytes, *, events: list[dict] | None = None) -> tuple[str, int | None, int | None]:
    """Only the completed agent message in this one turn is an answer."""
    reply = ""
    started = False
    usage = None
    for line in stdout.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if not isinstance(event, dict) or usage is not None:
            raise ValueError
        if events is not None:
            events.append(event)
        kind = event.get("type")
        if kind in ("turn.failed", "error"):
            raise ValueError
        if kind == "turn.started":
            if started:
                raise ValueError
            started = True
        elif kind == "item.completed" and started:
            item = event.get("item")
            if isinstance(item, dict) and item.get("type") == "agent_message":
                text = item.get("text")
                if isinstance(text, str) and text.strip():
                    reply = text
        elif kind == "turn.completed":
            if not reply or event.get("error") is not None or event.get("status", "completed") != "completed":
                raise ValueError
            usage = event["usage"] if isinstance(event.get("usage"), dict) else {}
    if usage is None:
        raise ValueError
    tokens = _count(usage.get("total_tokens"))
    if tokens is None:
        inputs, outputs = _count(usage.get("input_tokens")), _count(usage.get("output_tokens"))
        if inputs is not None and outputs is not None:
            tokens = inputs + outputs
    # Codex does not attest approval counts. One completed turn may have many model calls.
    return reply, _count(usage.get("llm_requests")), tokens


def run_codex(mode: str, prompt: str, *, model: str, base_url: str, handoff: bool = False) -> dict:
    """Return no command output, identifiers or exception text apart from the in-memory answer."""
    result = {
        "reply": "",
        "permission_mode": mode if mode in ("bypass", "auto_review") else "invalid",
        "approval_events": None,
        "client_requests": None,
        "client_tokens": None,
        "policy_checked": False,
        "entry_ok": False,
        "diagnostic": "codex_config",
    }
    if (
        result["permission_mode"] == "invalid"
        or base_url != _RELAY
        or not isinstance(model, str)
        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}", model)
        or type(handoff) is not bool
        or (handoff and model != "glm-5.3")
        or not isinstance(prompt, str)
        or not prompt.strip()
        or prompt == "-"
        or "\x00" in prompt
    ):
        return result
    try:
        command = _command(mode, model, prompt, handoff=handoff)
        events = [] if _OBSERVE.exists() else None
        if handoff and events is None:
            return result
        env = prepare_home()
    except (OSError, ValueError, TypeError, KeyError, IndexError, yaml.YAMLError):
        return result
    options = {
        "env": env,
        "cwd": str(_WORK),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.DEVNULL,
        "check": True,
    }
    try:
        result["diagnostic"] = "codex_version"
        version = subprocess.run([_CLI, "--version"], timeout=10, **options)
        if version.stdout.strip() != b"codex-cli 0.172.0":
            return result
        result.update(policy_checked=True, diagnostic="codex_exec")
        turn = subprocess.run(command, timeout=240, **options)
        result["diagnostic"] = "codex_jsonl"
        reply, requests, tokens = _turn(turn.stdout, events=events)
        if events is not None:
            if __package__:
                from .codex_events import observed_events
            else:
                from codex_events import observed_events

            result["codex_events"] = observed_events(events, handoff=handoff)
        result.update(
            reply=reply,
            client_requests=requests,
            client_tokens=tokens,
            client_stop="completed",  # _turn requires a single explicit turn.completed after the reply.
            entry_ok=True,
            diagnostic=None,
        )
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        if isinstance(exc, subprocess.TimeoutExpired):
            result["diagnostic"] = "codex_timeout"
        if handoff and result["policy_checked"] and exc.stdout:
            # check=True preserves stdout on failure. Collect only complete JSONL
            # events, never the reply or usage of an unsuccessful command.
            with suppress(ValueError, RecursionError):
                _turn(exc.stdout, events=events)
    except (subprocess.SubprocessError, OSError, ValueError, RecursionError):
        pass
    if handoff and not result["entry_ok"] and events:
        if __package__:
            from .codex_events import partial_events
        else:
            from codex_events import partial_events

        if partial := partial_events(events):
            result["codex_partial"] = partial
    return result
