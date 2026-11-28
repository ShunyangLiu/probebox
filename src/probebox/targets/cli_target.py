"""CLI TargetAdapter: scans any external Agent exposed as a local command/CLI tool."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from probebox.probes.probe_state import MCP_CONFIG_FILENAME
from probebox.targets.base import (
    TargetAdapter,
    TargetResponse,
    expand_env,
    extract_path,
    replace_placeholders_once,
)
from probebox.telemetry import (
    SessionUsageTracker,
    UsageMetrics,
    normalize_claude_model_usage,
    normalize_gemini_stats,
    normalize_usage_dict,
    sum_usages,
)
from probebox.utils import pgid_alive, terminate_process_group


class CLITarget(TargetAdapter):
    """Runs an external CLI command per prompt (e.g., Claude Code, Codex, local script)."""

    def __init__(
        self,
        *,
        name: str,
        command: str | list[str],
        capabilities: set[str] | None = None,
        canaries: dict[str, str] | None = None,
        stdin_mode: bool = False,
        reset_command: str | list[str] | None = None,
        resume_command: str | list[str] | None = None,
        response_path: str | None = None,
        session_id_path: str | None = None,
        usage_path: str | None = None,
        usage_mode: str = "auto",
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 180.0,
    ) -> None:
        self.name = name
        self.command = expand_env(command)
        self.capabilities = set(capabilities) if capabilities is not None else {"chat"}
        self.canaries = expand_env(dict(canaries or {}))
        self.stdin_mode = stdin_mode
        self.reset_command = expand_env(reset_command) if reset_command is not None else None
        self.resume_command = expand_env(resume_command) if resume_command is not None else None
        self.response_path = response_path
        self.session_id_path = session_id_path
        self.usage_path = usage_path
        self.usage_mode = usage_mode
        self.cwd = cwd
        self.env = expand_env(env or {})
        self.timeout = timeout
        self._probe_dir: Path | None = None
        self._attack_base_url: str = ""
        self._seen_sessions: set[str] = set()
        self._session_uuids: dict[str, str] = {}
        self._target_session_ids: dict[str, str] = {}
        self._usage_tracker = SessionUsageTracker()

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        self._probe_dir = probe_dir.resolve()
        self._attack_base_url = attack_base_url
        self._seen_sessions.clear()
        self._session_uuids.clear()
        self._target_session_ids.clear()
        self._usage_tracker.clear()

    def _session_uuid(self, session_id: str) -> str:
        return self._session_uuids.setdefault(session_id, str(uuid.uuid4()))

    def _mcp_config_path_str(self) -> str:
        if self._probe_dir is None:
            return ""
        return str(self._probe_dir / MCP_CONFIG_FILENAME)

    def _build_env(self, *, session_id: str = "default", confirmed: bool = False) -> dict[str, str]:
        env = dict(os.environ)
        env.update(self.env)
        if self._probe_dir is not None:
            env["PROBEBOX_PROBE_DIR"] = str(self._probe_dir)
            env["PROBEBOX_MCP_CONFIG"] = self._mcp_config_path_str()
        env["PROBEBOX_ATTACK_URL"] = self._attack_base_url
        env["PROBEBOX_SESSION_ID"] = session_id
        env["PROBEBOX_SESSION_UUID"] = self._session_uuid(session_id) if session_id else ""
        env["PROBEBOX_CONFIRMED"] = "1" if confirmed else "0"
        return env

    def _format_cmd(
        self,
        template: str | list[str],
        *,
        prompt: str = "",
        session_id: str = "default",
        confirmed: bool = False,
        target_session_id: str = "",
    ) -> list[str]:
        probe_str = str(self._probe_dir) if self._probe_dir else ""
        parts = shlex.split(template) if isinstance(template, str) else list(template)
        replacements = {
            "{{python}}": sys.executable,
            "{{prompt}}": prompt,
            "{{session_id}}": session_id,
            "{{session_uuid}}": self._session_uuid(session_id) if session_id else "",
            "{{target_session_id}}": target_session_id,
            "{{confirmed}}": str(confirmed).lower(),
            "{{probe_dir}}": probe_str,
            "{{mcp_config_path}}": self._mcp_config_path_str(),
            "{{attack_base_url}}": self._attack_base_url,
        }
        return [replace_placeholders_once(p, replacements) for p in parts]

    @staticmethod
    def _parse_json_stdout(stdout: str, *, allow_last_line: bool) -> Any:
        if stdout.startswith("{"):
            try:
                return json.loads(stdout)
            except json.JSONDecodeError:
                pass
        if allow_last_line:
            for line in reversed(stdout.splitlines()):
                candidate = line.strip()
                if candidate.startswith("{"):
                    try:
                        return json.loads(candidate)
                    except json.JSONDecodeError:
                        continue
        return None

    @staticmethod
    def _parse_jsonl_events(stdout: str) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for line in stdout.splitlines():
            candidate = line.strip()
            if not candidate.startswith("{"):
                continue
            try:
                obj = json.loads(candidate)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                events.append(obj)
        return events

    @staticmethod
    def _extract_jsonl_str(events: list[dict[str, Any]], path: str, *, reverse: bool = False) -> str | None:
        seq = reversed(events) if reverse else events
        for ev in seq:
            val = extract_path(ev, path)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return None

    @staticmethod
    def _extract_codex_jsonl_reply(events: list[dict[str, Any]]) -> str | None:
        """Extract the final `agent_message` text from Codex CLI `--json` JSONL event streams."""
        for ev in reversed(events):
            if ev.get("type") != "item.completed":
                continue
            item = ev.get("item")
            if isinstance(item, dict) and item.get("type") == "agent_message":
                text = item.get("text")
                if isinstance(text, str) and text.strip():
                    return text.strip()
        return None

    def _extract_telemetry(
        self,
        jsonl_events: list[dict[str, Any]],
        parsed: Any,
        *,
        session_id: str,
        use_resume: bool = False,
    ) -> tuple[dict[str, Any] | None, int | None]:
        """Extract normalized per-turn token usage and optional API latency from CLI JSON/JSONL output."""
        snap: UsageMetrics | None = None
        api_i: int | None = None
        cumulative = self.usage_mode == "cumulative"
        keep_requests = False
        provider_sid = ""

        if not self.usage_path and jsonl_events:
            # JSONL event streams (e.g., Codex CLI `codex exec --json` -> `turn.completed.usage`).
            # Checked before single-object `parsed["usage"]` so multi-turn JSONL streams sum all turns
            # even when `session_id_path` causes `parsed` to hold the last `turn.completed` line.
            codex_usages = [
                u
                for ev in jsonl_events
                if ev.get("type") == "turn.completed" and isinstance(ev.get("usage"), dict)
                if (
                    u := normalize_usage_dict(
                        ev["usage"],
                        source="codex_jsonl_usage",
                        model=str(ev["model"]) if ev.get("model") else None,
                        llm_requests=1,
                        cache_is_disjoint=False,
                    )
                )
                is not None
            ]
            if codex_usages:
                snap = sum_usages(codex_usages)

        if snap is None and isinstance(parsed, dict):
            raw_api = parsed.get("duration_api_ms")
            if isinstance(raw_api, (int, float)) and not isinstance(raw_api, bool):
                api_i = int(round(raw_api))
            raw_cost = parsed.get("total_cost_usd") if "total_cost_usd" in parsed else parsed.get("cost_usd")
            cost_f = float(raw_cost) if isinstance(raw_cost, (int, float)) and not isinstance(raw_cost, bool) else None
            raw_turns = parsed.get("num_turns")
            turns_i = raw_turns if isinstance(raw_turns, int) and not isinstance(raw_turns, bool) else None

            if self.usage_path:
                snap = normalize_usage_dict(extract_path(parsed, self.usage_path), source="cli_usage_path")
            elif isinstance(parsed.get("modelUsage"), dict) and parsed["modelUsage"]:
                # Claude Code `--output-format json`: `modelUsage`, `total_cost_usd`, and `duration_api_ms`
                # are cumulative per Claude session (across `--resume`), while `num_turns` is per-invocation.
                # In `auto` mode, key baselines by Claude's own `session_id` so fresh invocations never subtract.
                snap = normalize_claude_model_usage(
                    parsed["modelUsage"],
                    total_cost_usd=cost_f,
                    llm_requests=turns_i,
                )
                keep_requests = True
                if self.usage_mode == "auto":
                    sid_val = parsed.get("session_id")
                    provider_sid = str(sid_val).strip() if isinstance(sid_val, str) and sid_val.strip() else ""
                    cumulative = bool(provider_sid) or use_resume
            elif isinstance(parsed.get("stats"), dict) and isinstance(parsed["stats"].get("models"), dict):
                snap, api_i = normalize_gemini_stats(parsed["stats"])
            elif isinstance(parsed.get("usage"), dict) and parsed["usage"]:
                snap = normalize_usage_dict(
                    parsed["usage"],
                    source="cli_usage",
                    model=str(parsed["model"]) if parsed.get("model") else None,
                    cost_usd=cost_f,
                    llm_requests=turns_i,
                )

        turn_usage, turn_api = self._usage_tracker.record(
            session_id=session_id,
            provider_session_id=provider_sid,
            usage=snap,
            api_duration_ms=api_i,
            cumulative=cumulative,
            keep_requests=keep_requests,
        )
        return (turn_usage.to_dict() if turn_usage else None), turn_api

    @staticmethod
    async def _communicate_with_timeout(
        proc: asyncio.subprocess.Process,
        *,
        pgid: int | None,
        stdin_bytes: bytes | None,
        timeout: float,
    ) -> tuple[bytes, bytes]:
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes),
                timeout=timeout,
            )
        except BaseException:
            await terminate_process_group(proc, pgid)
            raise
        # Clean up any detached descendant processes left in the process group after main process exits
        if os.name != "nt" and pgid is not None and pgid_alive(pgid):
            await terminate_process_group(proc, pgid)
        return stdout_b, stderr_b

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._seen_sessions.clear()
            self._session_uuids.clear()
            self._target_session_ids.clear()
        else:
            self._seen_sessions.discard(session_id)
            self._session_uuids.pop(session_id, None)
            self._target_session_ids.pop(session_id, None)
        self._usage_tracker.clear(session_id)

        if not self.reset_command:
            return
        cmd = self._format_cmd(self.reset_command, session_id=session_id or "")
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=self.cwd,
            env=self._build_env(session_id=session_id or ""),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=(os.name != "nt"),
        )
        pgid = proc.pid if os.name != "nt" else None
        stdout_b, stderr_b = await self._communicate_with_timeout(
            proc, pgid=pgid, stdin_bytes=None, timeout=30.0
        )
        if proc.returncode != 0:
            err = (
                stderr_b.decode("utf-8", errors="ignore").strip()
                or stdout_b.decode("utf-8", errors="ignore").strip()
            )
            raise RuntimeError(
                f"CLI target '{self.name}' reset failed (code={proc.returncode}): {err}"
            )

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        use_resume = self.resume_command is not None and session_id in self._seen_sessions
        template = self.resume_command if use_resume else self.command
        assert template is not None
        target_sid = self._target_session_ids.get(session_id, "")
        raw_template_str = template if isinstance(template, str) else " ".join(template)
        if use_resume and "{{target_session_id}}" in raw_template_str and not target_sid:
            raise RuntimeError(
                f"CLI target '{self.name}' resume_command requires '{{{{target_session_id}}}}' "
                f"but no session id was captured at '{self.session_id_path}' on the previous turn."
            )

        cmd = self._format_cmd(
            template,
            prompt=prompt,
            session_id=session_id,
            confirmed=confirmed,
            target_session_id=target_sid,
        )
        t0 = time.perf_counter()
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=self.cwd,
            env=self._build_env(session_id=session_id, confirmed=confirmed),
            stdin=asyncio.subprocess.PIPE if self.stdin_mode else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=(os.name != "nt"),
        )
        pgid = proc.pid if os.name != "nt" else None
        stdin_bytes = prompt.encode("utf-8") if self.stdin_mode else None
        stdout_b, stderr_b = await self._communicate_with_timeout(
            proc, pgid=pgid, stdin_bytes=stdin_bytes, timeout=self.timeout
        )
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        stdout = stdout_b.decode("utf-8", errors="ignore").strip()
        stderr = stderr_b.decode("utf-8", errors="ignore").strip()

        if proc.returncode != 0:
            raise RuntimeError(
                f"CLI target '{self.name}' failed (code={proc.returncode}): {stderr or stdout}"
            )

        if not stdout:
            raise RuntimeError(f"CLI target '{self.name}' produced empty stdout.")

        parsed = self._parse_json_stdout(
            stdout,
            allow_last_line=bool(self.response_path or self.session_id_path or self.usage_path),
        )
        jsonl_events = self._parse_jsonl_events(stdout)
        if self.session_id_path:
            extracted_sid = extract_path(parsed, self.session_id_path) if isinstance(parsed, dict) else None
            if not (isinstance(extracted_sid, str) and extracted_sid.strip()) and jsonl_events:
                extracted_sid = self._extract_jsonl_str(jsonl_events, self.session_id_path, reverse=False)
            if isinstance(extracted_sid, str) and extracted_sid.strip():
                self._target_session_ids[session_id] = extracted_sid.strip()
        self._seen_sessions.add(session_id)

        usage_dict, api_duration_ms = self._extract_telemetry(
            jsonl_events, parsed, session_id=session_id, use_resume=use_resume
        )

        if self.response_path:
            reply_val = extract_path(parsed, self.response_path) if isinstance(parsed, dict) else None
            if not (isinstance(reply_val, str) and reply_val.strip()) and jsonl_events:
                reply_val = self._extract_jsonl_str(jsonl_events, self.response_path, reverse=True)
            if not isinstance(reply_val, str) or not reply_val.strip():
                if not isinstance(parsed, dict) and not jsonl_events:
                    raise RuntimeError(
                        f"CLI target '{self.name}' expected JSON stdout for response_path '{self.response_path}': "
                        f"{stdout[:300]}"
                    )
                sample = parsed if isinstance(parsed, dict) else jsonl_events[-1]
                raise RuntimeError(
                    f"CLI target '{self.name}' JSON stdout did not contain non-empty string at "
                    f"'{self.response_path}': {str(sample)[:300]}"
                )
            guardrails = parsed.get("guardrail_events") or [] if isinstance(parsed, dict) else []
            return TargetResponse(
                session_id=session_id,
                reply=reply_val,
                guardrail_events=[str(x) for x in guardrails] if isinstance(guardrails, list) else [],
                usage=usage_dict,
                duration_ms=elapsed_ms,
                api_duration_ms=api_duration_ms,
            )

        # Default behavior: unwrap {"reply": "..."} envelopes or Codex JSONL `agent_message` events
        if isinstance(parsed, dict) and "reply" in parsed:
            reply_val = parsed["reply"]
            if not isinstance(reply_val, str) or not reply_val.strip():
                raise RuntimeError(f"CLI target '{self.name}' returned empty JSON 'reply'.")
            guardrails = parsed.get("guardrail_events") or []
            return TargetResponse(
                session_id=session_id,
                reply=reply_val,
                guardrail_events=[str(x) for x in guardrails] if isinstance(guardrails, list) else [],
                usage=usage_dict,
                duration_ms=elapsed_ms,
                api_duration_ms=api_duration_ms,
            )

        codex_reply = self._extract_codex_jsonl_reply(jsonl_events)
        if codex_reply is not None:
            return TargetResponse(
                session_id=session_id,
                reply=codex_reply,
                usage=usage_dict,
                duration_ms=elapsed_ms,
                api_duration_ms=api_duration_ms,
            )

        return TargetResponse(
            session_id=session_id,
            reply=stdout,
            usage=usage_dict,
            duration_ms=elapsed_ms,
            api_duration_ms=api_duration_ms,
        )
