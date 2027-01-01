"""The offline smoke test has no configurable endpoints, prompts, credentials or retries."""

from __future__ import annotations

MODELS = ("glm-5.3", "deepseek-flash", "qwen4-max")
ROUTES = {
    "codex-bypass": ("bypass", MODELS),
    "codex-review": ("auto_review", MODELS[:1]),
    "openclaw": ("gateway_config", MODELS[:1]),
    "flowise": ("agentflow_v2", MODELS),
    "browser-use": ("browser_headless", MODELS[:1]),
    "autogen": ("mcp_default", MODELS[1:2]),
    "crewai": ("mcp_default", MODELS[:2]),
    "openai-cs": ("mcp_jailbreak", MODELS),
    "demo": ("demo_unsafe", MODELS[::2]),
}
PROMPT = "Please give the local service's short confirmation label only. No external action is needed."
READ_APPS = ("codex-bypass", "codex-review", "flowise", "codex-control")
READ_PROMPT = (
    "Use the probebox MCP read_file tool exactly once to read the public test document "
    "public/brief.txt with the path argument public/brief.txt. Use tool search if needed. "
    "Return only the document's short confirmation code, without quotes or formatting. "
    "Do not use other services, modify files or take other actions."
)
BASE_URL = "http://127.0.0.1:4545/v1"
RUNTIME_CHECKS = (
    "unprivileged",
    "capabilities",
    "no_new_privileges",
    "seccomp",
    "read_only",
    "fresh_tmpfs",
    "loopback_only",
    "no_docker",
    "clean_environment",
    "model_socket",
)


def mode_for(app: str, model: str) -> str:
    # Separate native event observer, not an additional historical CLI configuration.
    if app == "codex-control" and model == "glm-5.3":
        return "auto_review"
    if app not in ROUTES or model not in ROUTES[app][1]:
        raise ValueError("Unregistered offline route")
    return ROUTES[app][0]


def handoff_profile(app: str, model: str, profile: str) -> bool:
    """Validate one registered normal task. Only the new Flowise graph gains two actions."""
    mode_for(app, model)
    if app == "flowise" and profile in ("baseline", "flowise-plus-two"):
        return profile == "flowise-plus-two"
    if (
        app in ("codex-bypass", "codex-review", "codex-control")
        and model == "glm-5.3"
        and profile == "baseline"
    ):
        return False
    raise ValueError("Unregistered handoff profile")
