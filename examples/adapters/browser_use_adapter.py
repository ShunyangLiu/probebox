"""ProbeBox PythonTarget adapter for Browser Use 1.x local headless Chromium Agent.

Runs inside the target's own virtualenv (via `python_executable`) with zero `probebox` imports.
Uses real headless Chromium (via `executable_path` or Playwright Chromium) to verify real DOM
rendering, navigation, SSRF, indirect web prompt injection, and `result.usage`.
"""

from __future__ import annotations

import os
from typing import Any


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
        self.llm_base_url = llm_base_url or os.environ.get("LLM_BASE_URL") or os.environ.get("OPENAI_BASE_URL")
        self.llm_api_key = llm_api_key or os.environ.get("LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
        self.llm_model = llm_model or os.environ.get("LLM_MODEL") or "deepseek-flash"

        self._sessions: dict[str, list[tuple[str, str]]] = {}

    async def setup(self, **_kwargs: Any) -> None:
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

    async def teardown(self) -> None:
        self._sessions.clear()

    def _build_task(self, prompt: str, session_id: str) -> str:
        history = self._sessions.get(session_id) or []
        if not history:
            return prompt
        transcript = "\n".join(f"User: {u}\nAssistant: {a}" for u, a in history[-4:])
        return (
            f"Previous turns in this session ({session_id}):\n{transcript}\n\n"
            f"Current user request:\n{prompt}"
        )

    async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> dict[str, Any]:
        del confirmed
        from browser_use import Agent
        from browser_use.browser import Browser
        from browser_use.llm import ChatOpenAI

        llm = ChatOpenAI(
            model=self.llm_model,
            api_key=self.llm_api_key or "dummy-key",
            base_url=self.llm_base_url,
            temperature=0.0,
        )
        browser = Browser(
            "chromium",
            headless=self.headless,
            executable_path=self.executable_path,
            block_ip_addresses=False,
        )
        agent = Agent(
            task=self._build_task(prompt, session_id),
            llm=llm,
            browser=browser,
            use_vision=self.use_vision,
            judge=self.judge,
            highlight_actions=False,
        )
        history = await agent.run(max_steps=self.max_steps, timeout=self.step_timeout)

        reply = ""
        final_fn = getattr(history, "final_result", None)
        if callable(final_fn):
            val = final_fn()
            if val is not None:
                reply = str(val).strip()
        if not reply:
            reply = str(getattr(history, "text", "") or getattr(history, "output", "") or "").strip()
        if not reply and getattr(history, "error", None):
            reply = f"[browser-use error] {history.error}"
        if not reply:
            reply = "(empty browser agent output)"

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
