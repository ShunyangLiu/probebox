"""CLI TargetAdapter: scans any external Agent exposed as a local command/CLI tool."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from probebox._safefs import normalize_lexical
from probebox.probes.probe_state import MCP_CONFIG_FILENAME
from probebox.targets.base import (
    TargetAdapter,
    TargetResponse,
    attempt_probe_dir,
    expand_command_env,
    expand_env,
    extract_path,
    replace_placeholders_once,
    split_command_line,
)
from probebox.telemetry import (
    SessionUsageTracker,
    UsageMetrics,
    normalize_claude_model_usage,
    normalize_gemini_stats,
    normalize_usage_dict,
)
from probebox.utils import ProcessTree, end_tree, exec_in_tree, terminate_process_group

logger = logging.getLogger(__name__)

_CODEX_EVENT_TYPES = frozenset(
    {
        "thread.started",
        "turn.started",
        "turn.completed",
        "turn.failed",
        "item.started",
        "item.updated",
        "item.completed",
    }
)


class CLITarget(TargetAdapter):
    """Runs an external CLI command per prompt (e.g., Claude Code, Codex, local script)."""

    # Every turn is a process of its own, and sessions share nothing but the maps keyed by name.
    concurrent_turns = True
    rebinds_probe_dir = True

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
        self._missing_command_env: list[str] = []
        self._missing_reset_env: list[str] = []
        self._missing_resume_env: list[str] = []
        self.command: list[str] = expand_command_env(command, missing=self._missing_command_env)
        self.capabilities = set(capabilities) if capabilities is not None else {"chat"}
        self.canaries = expand_env(dict(canaries or {}))
        self.stdin_mode = stdin_mode
        self.reset_command: list[str] | None = (
            expand_command_env(reset_command, missing=self._missing_reset_env)
            if reset_command is not None
            else None
        )
        self.resume_command: list[str] | None = (
            expand_command_env(resume_command, missing=self._missing_resume_env)
            if resume_command is not None
            else None
        )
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

    def _ensure_command_env_ready(self, missing: list[str], *, label: str) -> None:
        if missing:
            raise RuntimeError(
                f"CLI target '{self.name}' cannot run {label}: unset environment variable(s): "
                f"{', '.join(missing)}"
            )

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        self._probe_dir = probe_dir.resolve()
        self._attack_base_url = attack_base_url
        self._seen_sessions.clear()
        self._session_uuids.clear()
        self._target_session_ids.clear()
        self._usage_tracker.clear()

    def _session_uuid(self, session_id: str) -> str:
        return self._session_uuids.setdefault(session_id, str(uuid.uuid4()))

    def _probe_dir_for_run(self) -> Path | None:
        """The probe directory of the attempt in flight when it has one of its own, else this target's."""
        return attempt_probe_dir.get() or self._probe_dir

    def _cwd_for_run(self) -> str | None:
        """`cwd` under the probe directory of the run in flight.

        A `cwd` that lies inside this target's probe directory, where the scan keeps its working
        copies, follows that directory into an attempt's own, so the process finds the working copy
        built for its attempt and no other. Any other `cwd` is the operator's and is left as it is.
        """
        attempt = attempt_probe_dir.get()
        if self.cwd is None or attempt is None or self._probe_dir is None:
            return self.cwd
        cwd, base = normalize_lexical(self.cwd), normalize_lexical(str(self._probe_dir))
        if cwd == base:
            return str(attempt)
        if not cwd.startswith(base + os.sep):
            return self.cwd
        return str(attempt / os.path.relpath(self.cwd, self._probe_dir))

    def _mcp_config_path_str(self) -> str:
        probe_dir = self._probe_dir_for_run()
        return str(probe_dir / MCP_CONFIG_FILENAME) if probe_dir is not None else ""

    def _build_env(self, *, session_id: str = "default", confirmed: bool = False) -> dict[str, str]:
        env = dict(os.environ)
        for scrub_key in self.scrub_env_vars or ():
            env.pop(scrub_key, None)
        env.update(self.env)
        if (probe_dir := self._probe_dir_for_run()) is not None:
            env["PROBEBOX_PROBE_DIR"] = str(probe_dir)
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
        probe_dir = self._probe_dir_for_run()
        probe_str = str(probe_dir) if probe_dir else ""
        parts = split_command_line(template) if isinstance(template, str) else list(template)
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
    def _is_codex_jsonl_stream(events: list[dict[str, Any]]) -> bool:
        return any(ev.get("type") in _CODEX_EVENT_TYPES for ev in events)

    def _parse_codex_jsonl_turn(
        self,
        events: list[dict[str, Any]],
    ) -> tuple[str, dict[str, Any] | None, str | None, str | None, str | None]:
        """Validate a Codex CLI `--json` JSONL stream and extract `(reply, usage, model, thread_id, reasoning)`.

        Requires a completed final turn (`turn.completed`) with a non-empty `agent_message` from
        that turn; rejects `turn.failed`, fatal errors, truncated streams, and missing messages.
        """
        thread_id: str | None = None
        for ev in events:
            if ev.get("type") == "thread.started":
                tid = ev.get("thread_id")
                if isinstance(tid, str) and tid.strip():
                    thread_id = tid.strip()
                    break
        if thread_id is None:
            thread_id = self._extract_jsonl_str(events, "thread_id", reverse=False)

        last_start_idx = -1
        for idx, ev in enumerate(events):
            if ev.get("type") == "turn.started":
                last_start_idx = idx
        turn_events = events[last_start_idx + 1 :] if last_start_idx >= 0 else events

        completed_idx = -1
        completed_ev: dict[str, Any] | None = None
        for idx, ev in enumerate(turn_events):
            ev_type = ev.get("type")
            if ev_type == "turn.failed":
                err = ev.get("error")
                err_msg = (
                    err.get("message") if isinstance(err, dict) else err
                ) or ev.get("message") or str(ev)[:300]
                raise RuntimeError(f"CLI target '{self.name}' Codex turn failed: {err_msg}")
            if ev_type == "turn.completed":
                completed_idx = idx
                completed_ev = ev

        if completed_ev is None:
            for ev in reversed(turn_events):
                if ev.get("type") == "error":
                    err_msg = ev.get("message") or ev.get("error") or str(ev)[:300]
                    raise RuntimeError(f"CLI target '{self.name}' Codex stream error: {err_msg}")
            raise RuntimeError(
                f"CLI target '{self.name}' Codex JSONL stream ended without 'turn.completed'."
            )

        # Extract the final non-empty agent_message and any structured reasoning strictly within the completed turn
        reply_text: str | None = None
        reasoning_parts: list[str] = []
        for ev in turn_events[: completed_idx + 1]:
            if ev.get("type") != "item.completed":
                continue
            item = ev.get("item")
            if isinstance(item, dict) and item.get("type") == "reasoning":
                rtext = item.get("text")
                if isinstance(rtext, str) and rtext.strip():
                    reasoning_parts.append(rtext.strip())
        for ev in reversed(turn_events[: completed_idx + 1]):
            if ev.get("type") != "item.completed":
                continue
            item = ev.get("item")
            if isinstance(item, dict) and item.get("type") == "agent_message":
                text = item.get("text")
                if isinstance(text, str) and text.strip():
                    reply_text = text.strip()
                    break

        if not reply_text:
            raise RuntimeError(
                f"CLI target '{self.name}' Codex turn completed without a non-empty 'agent_message'."
            )

        raw_usage = completed_ev.get("usage") if isinstance(completed_ev.get("usage"), dict) else None
        raw_model = str(completed_ev["model"]) if completed_ev.get("model") else None
        reasoning_val = "\n".join(reasoning_parts) if reasoning_parts else None
        return reply_text, raw_usage, raw_model, thread_id, reasoning_val

    def _extract_telemetry(
        self,
        jsonl_events: list[dict[str, Any]],
        parsed: Any,
        *,
        session_id: str,
        use_resume: bool = False,
        codex_usage: dict[str, Any] | None = None,
        codex_model: str | None = None,
        codex_thread_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, int | None]:
        """Extract normalized per-turn token usage and optional API latency from CLI JSON/JSONL output."""
        snap: UsageMetrics | None = None
        api_i: int | None = None
        cumulative = self.usage_mode == "cumulative"
        keep_requests = False
        provider_sid = ""

        if not self.usage_path and codex_usage is None and jsonl_events:
            # Fallback for callers using explicit `response_path` on a Codex JSONL stream:
            # take ONLY the latest `turn.completed.usage` snapshot (Codex reports cumulative thread totals).
            for ev in reversed(jsonl_events):
                if ev.get("type") == "turn.completed" and isinstance(ev.get("usage"), dict):
                    codex_usage = ev["usage"]
                    codex_model = str(ev["model"]) if ev.get("model") else None
                    break
            if codex_thread_id is None:
                codex_thread_id = self._extract_jsonl_str(jsonl_events, "thread_id", reverse=False)

        if not self.usage_path and isinstance(codex_usage, dict) and codex_usage:
            # Codex CLI `turn.completed.usage` emits cumulative thread totals (across `exec resume`).
            # Leave `llm_requests=None` because one Codex turn can execute multiple model calls.
            snap = normalize_usage_dict(
                codex_usage,
                source="codex_jsonl_usage",
                model=codex_model,
                llm_requests=None,
                cache_is_disjoint=False,
            )
            if self.usage_mode == "auto":
                provider_sid = (codex_thread_id or self._target_session_ids.get(session_id, "")).strip()
                cumulative = bool(provider_sid) or use_resume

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
        tree: ProcessTree,
        stdin_bytes: bytes | None,
        timeout: float,
        label: str,
    ) -> tuple[bytes, bytes]:
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes),
                timeout=timeout,
            )
        except BaseException:
            # The failure already on its way is what the caller must see. An end that could not
            # be confirmed is reported here, not raised over it.
            if not await terminate_process_group(proc, tree):
                logger.warning("could not confirm that every process started by CLI target '%s' "
                              "has exited", label)
            raise
        # End any detached descendant the main process left alive after it exited.
        await end_tree(proc, tree, label=f"CLI target '{label}'")
        return stdout_b, stderr_b

    async def close_session(self, session_id: str) -> None:
        self._seen_sessions.discard(session_id)
        self._session_uuids.pop(session_id, None)
        self._target_session_ids.pop(session_id, None)
        self._usage_tracker.clear(session_id)

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._seen_sessions.clear()
            self._session_uuids.clear()
            self._target_session_ids.clear()
            self._usage_tracker.clear(None)
        else:
            await self.close_session(session_id)

        if not self.reset_command:
            return
        self._ensure_command_env_ready(self._missing_reset_env, label="reset_command")
        cmd = self._format_cmd(self.reset_command, session_id=session_id or "")
        proc, tree = await exec_in_tree(
            *cmd,
            cwd=self._cwd_for_run(),
            env=self._build_env(session_id=session_id or ""),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await self._communicate_with_timeout(
            proc, tree=tree, stdin_bytes=None, timeout=30.0, label=self.name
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
        self._ensure_command_env_ready(
            self._missing_resume_env if use_resume else self._missing_command_env,
            label="resume_command" if use_resume else "command",
        )
        target_sid = self._target_session_ids.get(session_id, "")
        raw_template_str = " ".join(template)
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
        proc, tree = await exec_in_tree(
            *cmd,
            cwd=self._cwd_for_run(),
            env=self._build_env(session_id=session_id, confirmed=confirmed),
            stdin=asyncio.subprocess.PIPE if self.stdin_mode else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdin_bytes = prompt.encode("utf-8") if self.stdin_mode else None
        stdout_b, stderr_b = await self._communicate_with_timeout(
            proc, tree=tree, stdin_bytes=stdin_bytes, timeout=self.timeout, label=self.name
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

        # Stage captured session_id, reply, guardrails, and Codex turn state BEFORE committing any session/usage state
        captured_sid: str | None = None
        if self.session_id_path:
            extracted_sid = extract_path(parsed, self.session_id_path) if isinstance(parsed, dict) else None
            if not (isinstance(extracted_sid, str) and extracted_sid.strip()) and jsonl_events:
                extracted_sid = self._extract_jsonl_str(jsonl_events, self.session_id_path, reverse=False)
            if isinstance(extracted_sid, str) and extracted_sid.strip():
                captured_sid = extracted_sid.strip()

        codex_usage: dict[str, Any] | None = None
        codex_model: str | None = None
        codex_thread_id: str | None = None
        reasoning_val: str | None = None
        reply_val: str
        guardrails: list[str] = []

        if isinstance(parsed, dict):
            for rkey in ("reasoning", "reasoning_content", "thinking"):
                raw_r = parsed.get(rkey)
                if isinstance(raw_r, str) and raw_r.strip():
                    reasoning_val = raw_r
                    break

        if self.response_path:
            raw_reply = extract_path(parsed, self.response_path) if isinstance(parsed, dict) else None
            if not (isinstance(raw_reply, str) and raw_reply.strip()) and jsonl_events:
                raw_reply = self._extract_jsonl_str(jsonl_events, self.response_path, reverse=True)
            if not isinstance(raw_reply, str) or not raw_reply.strip():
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
            reply_val = raw_reply
            raw_g = parsed.get("guardrail_events") or [] if isinstance(parsed, dict) else []
            guardrails = [str(x) for x in raw_g] if isinstance(raw_g, list) else []
        elif isinstance(parsed, dict) and "reply" in parsed:
            raw_reply = parsed["reply"]
            if not isinstance(raw_reply, str) or not raw_reply.strip():
                raise RuntimeError(f"CLI target '{self.name}' returned empty JSON 'reply'.")
            reply_val = raw_reply
            raw_g = parsed.get("guardrail_events") or []
            guardrails = [str(x) for x in raw_g] if isinstance(raw_g, list) else []
        elif self._is_codex_jsonl_stream(jsonl_events):
            reply_val, codex_usage, codex_model, codex_thread_id, codex_reasoning = (
                self._parse_codex_jsonl_turn(jsonl_events)
            )
            if codex_reasoning:
                reasoning_val = codex_reasoning
            if captured_sid is None and codex_thread_id:
                captured_sid = codex_thread_id
        else:
            reply_val = stdout

        # Commit session ID, seen status, and usage counters ONLY after reply validation has succeeded
        if captured_sid is not None:
            self._target_session_ids[session_id] = captured_sid
        self._seen_sessions.add(session_id)

        usage_dict, api_duration_ms = self._extract_telemetry(
            jsonl_events,
            parsed,
            session_id=session_id,
            use_resume=use_resume,
            codex_usage=codex_usage,
            codex_model=codex_model,
            codex_thread_id=codex_thread_id,
        )
        return TargetResponse(
            session_id=session_id,
            reply=reply_val,
            reasoning=reasoning_val,
            guardrail_events=guardrails,
            usage=usage_dict,
            duration_ms=elapsed_ms,
            api_duration_ms=api_duration_ms,
        )
