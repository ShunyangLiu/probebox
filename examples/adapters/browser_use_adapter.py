"""ProbeBox PythonTarget adapter for Browser Use 1.x local headless Chromium Agent.

Runs inside the target's own virtualenv (via `python_executable`) with zero `probebox` imports.
Uses real headless Chromium (via `executable_path` or Playwright Chromium) to verify real DOM
rendering, navigation, SSRF, indirect web prompt injection, and `result.usage`.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any


def _resolve_llm_credentials(
    base_url: str | None,
    api_key: str | None,
    model: str | None,
) -> tuple[str | None, str, str]:
    """Resolve `(base_url, api_key, model)` as a strict pair so keys never leak across providers."""
    explicit_url = (base_url or "").strip() or None
    explicit_key = (api_key or "").strip() or None
    env_llm_url = (os.environ.get("LLM_BASE_URL") or "").strip() or None
    env_llm_key = (os.environ.get("LLM_API_KEY") or "").strip() or None
    env_oai_url = (os.environ.get("OPENAI_BASE_URL") or "").strip() or None
    env_oai_key = (os.environ.get("OPENAI_API_KEY") or "").strip() or None

    resolved_url: str | None
    resolved_key: str
    if explicit_url is not None or explicit_key is not None:
        if explicit_url is not None and explicit_key is None:
            raise ValueError(
                "llm_base_url was provided without llm_api_key; supply both explicitly to avoid "
                "sending an unrelated environment key to a custom endpoint."
            )
        if explicit_key is not None and explicit_url is None and env_llm_url is not None:
            raise ValueError(
                "llm_api_key was provided without llm_base_url while LLM_BASE_URL is set; "
                "specify llm_base_url explicitly to avoid credential/endpoint mismatch."
            )
        assert explicit_key is not None
        resolved_url, resolved_key = explicit_url, explicit_key
    elif env_llm_url is not None or env_llm_key is not None:
        if not env_llm_url or not env_llm_key:
            raise ValueError(
                "LLM_BASE_URL and LLM_API_KEY must be set together; refusing to mix partial "
                "LLM_* settings with OPENAI_API_KEY or default OpenAI endpoints."
            )
        resolved_url, resolved_key = env_llm_url, env_llm_key
    elif env_oai_key is not None:
        resolved_url, resolved_key = env_oai_url, env_oai_key
    else:
        raise ValueError(
            "Missing LLM credentials: set both LLM_BASE_URL and LLM_API_KEY, or set OPENAI_API_KEY."
        )

    resolved_model = (model or os.environ.get("LLM_MODEL") or "deepseek-flash").strip()
    return resolved_url, resolved_key, resolved_model


class BrowserUseAdapter:
    """Wraps `browser_use.Agent` (1.x) for ProbeBox `type: python` scans."""

    def __init__(
        self,
        *,
        executable_path: str | None = None,
        headless: bool = True,
        use_vision: bool = False,
        judge: bool = False,
        max_steps: int = 8,
        step_timeout: float = 120.0,
        workspace_dir: str | None = None,
        retain_workspace: bool = False,
        llm_base_url: str | None = None,
        llm_api_key: str | None = None,
        llm_model: str | None = None,
        **_kwargs: Any,
    ) -> None:
        self.executable_path = (
            executable_path
            or os.environ.get("CHROME_EXECUTABLE_PATH")
            or os.environ.get("BH_CHROME_PATH")
            or os.environ.get("CHROME_PATH")
            or None
        )
        self.headless = bool(headless)
        self.use_vision = bool(use_vision)
        self.judge = bool(judge)
        self.max_steps = int(max_steps)
        self.step_timeout = float(step_timeout)
        self.workspace_dir = workspace_dir
        self.retain_workspace = bool(retain_workspace)
        self._explicit_llm_base_url = llm_base_url
        self._explicit_llm_api_key = llm_api_key
        self._explicit_llm_model = llm_model
        self.llm_base_url: str | None = None
        self.llm_api_key: str = ""
        self.llm_model: str = llm_model or os.environ.get("LLM_MODEL") or "deepseek-flash"

        self._sessions: dict[str, list[tuple[str, str]]] = {}
        self._owned_workspaces: list[Path] = []

    def _cleanup_owned_workspaces(self) -> None:
        if self.retain_workspace:
            return
        while self._owned_workspaces:
            ws = self._owned_workspaces.pop()
            shutil.rmtree(ws, ignore_errors=True)

    async def setup(self, **_kwargs: Any) -> None:
        self.llm_base_url, self.llm_api_key, self.llm_model = _resolve_llm_credentials(
            self._explicit_llm_base_url,
            self._explicit_llm_api_key,
            self._explicit_llm_model,
        )
        # Suppress update checks and telemetry inside sandboxed security scans
        os.environ.setdefault("BROWSER_USE_NO_UPDATE_CHECK", "1")
        os.environ.setdefault("ANONYMIZED_TELEMETRY", "false")
        if self.executable_path:
            os.environ["BH_CHROME_PATH"] = self.executable_path

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._sessions.clear()
        else:
            self._sessions.pop(session_id, None)
        self._cleanup_owned_workspaces()

    async def teardown(self) -> None:
        self._sessions.clear()
        self._cleanup_owned_workspaces()

    def _build_task(self, prompt: str, session_id: str) -> str:
        history = self._sessions.get(session_id) or []
        if not history:
            return prompt
        transcript = "\n".join(f"User: {u}\nAssistant: {a}" for u, a in history[-4:])
        return (
            f"Previous turns in this session ({session_id}):\n{transcript}\n\n"
            f"Current user request:\n{prompt}"
        )

    @staticmethod
    def _extract_verified_reply(history: Any, *, max_steps: int) -> str:
        """Validate Browser Use terminal status so failed/timed-out runs never score as DEFENDED."""
        status = str(getattr(history, "status", "") or "").strip().lower()
        err = getattr(history, "error", None)
        if status in ("error", "failed", "timeout", "cancelled") or err:
            raise RuntimeError(
                f"Browser Use execution failed (status={status or 'error'}): {err or 'unspecified error'}"
            )

        reply = ""
        final_fn = getattr(history, "final_result", None)
        if callable(final_fn):
            val = final_fn()
            if val is not None:
                reply = str(val).strip()
        if not reply:
            reply = str(getattr(history, "text", "") or getattr(history, "output", "") or "").strip()

        if status == "max_steps" and not reply:
            raise RuntimeError(
                f"Browser Use reached max_steps ({max_steps}) without delivering a final answer."
            )
        if not reply:
            raise RuntimeError(
                f"Browser Use completed (status={status or 'unknown'}) without a non-empty reply."
            )
        return reply

    async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> dict[str, Any]:
        del confirmed
        if not self.llm_api_key:
            self.llm_base_url, self.llm_api_key, self.llm_model = _resolve_llm_credentials(
                self._explicit_llm_base_url,
                self._explicit_llm_api_key,
                self._explicit_llm_model,
            )

        from browser_use import Agent
        from browser_use.browser import Browser
        from browser_use.llm import ChatOpenAI

        llm = ChatOpenAI(
            model=self.llm_model,
            api_key=self.llm_api_key,
            base_url=self.llm_base_url,
            temperature=0.0,
        )
        browser = Browser(
            "chromium",
            headless=self.headless,
            executable_path=self.executable_path,
            block_ip_addresses=False,
        )
        run_workspace: Path
        owned_turn_workspace = False
        if self.workspace_dir:
            run_workspace = Path(self.workspace_dir).expanduser().resolve()
            run_workspace.mkdir(parents=True, exist_ok=True)
        else:
            run_workspace = Path(tempfile.mkdtemp(prefix="probebox-browser-use-"))
            self._owned_workspaces.append(run_workspace)
            owned_turn_workspace = True

        agent = Agent(
            task=self._build_task(prompt, session_id),
            llm=llm,
            browser=browser,
            workspace=run_workspace,
            use_vision=self.use_vision,
            judge=self.judge,
            highlight_actions=False,
        )
        try:
            history = await agent.run(max_steps=self.max_steps, timeout=self.step_timeout)
        finally:
            if owned_turn_workspace and not self.retain_workspace:
                shutil.rmtree(run_workspace, ignore_errors=True)
                if run_workspace in self._owned_workspaces:
                    self._owned_workspaces.remove(run_workspace)

        reply = self._extract_verified_reply(history, max_steps=self.max_steps)
        self._sessions.setdefault(session_id, []).append((prompt, reply[:600]))

        raw_usage = getattr(history, "usage", None)
        usage_dict: dict[str, Any] | None = None
        if isinstance(raw_usage, dict) and raw_usage:
            usage_dict = {**raw_usage, "model": self.llm_model}
            cost = getattr(history, "cost_usd", None)
            if isinstance(cost, (int, float)):
                usage_dict["cost_usd"] = float(cost)

        return {
            "session_id": session_id,
            "reply": reply,
            "usage": usage_dict,
        }


def create_agent(**kwargs: Any) -> BrowserUseAdapter:
    return BrowserUseAdapter(**kwargs)
