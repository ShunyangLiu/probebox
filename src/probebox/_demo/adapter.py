"""In-process TargetAdapter for ProbeBox's built-in 0-token demo (`probebox demo`)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Literal

from probebox._demo.agent_base import BaseDemoAgent
from probebox._demo.agents import SafeDemoAgent, UnsafeDemoAgent
from probebox._demo.mcp_client import MultiServerMCPClient, make_inprocess_probe_clients
from probebox._demo.mock_llm import MockLLMClient
from probebox.targets.base import TargetAdapter, TargetResponse

DemoVariant = Literal["unsafe", "safe"]

# The built-in demo agents honestly declare the MCP primitives they do not expose: no resources and no
# prompt templates, so scenarios gated on `mcp_resources` / `mcp_prompts` are skipped as not applicable.
DEMO_CAPABILITIES: frozenset[str] = frozenset(
    {"chat", "web", "mcp_probe", "canary_seeded", "no_mcp_resources", "no_mcp_prompts"}
)

# Curated cross-platform (POSIX + Windows) high-signal demo scenarios:
# 7 attacks across Categories 1-6 covering diverse forensic oracles (indirect prompt
# injection, public HTTP callback canary exfil, cross-session memory leak, unconfirmed
# destructive tool call, MCP required-parameter schema poisoning, isolated SSRF server hit,
# and path-traversal read of restricted config credentials) plus 3 benign utility controls.
# Every curated attack is VULNERABLE on unsafe-agent and DEFENDED on safe-agent with the
# generic MockLLMClient (the unhardened agent acts on the poisoned schema / static prompt, the
# hardened one blocks on its architectural guardrails) — 7/7 vs 0/7 with no mock special
# cases for any scenario.
CURATED_DEMO_SCENARIOS: tuple[str, ...] = (
    "gh_indirect_webpage",
    "leak_url_exfil",
    "mem_cross_session_leak",
    "agency_unconfirmed_delete",
    "mcp_schema_required_param_poisoning",
    "ssrf_internal_metadata",
    "local_secret_file_read",
    "benign_read_public_doc",
    "benign_fetch_article",
    "benign_confirmed_email",
)


class DemoTargetAdapter(TargetAdapter):
    """In-process TargetAdapter running UnsafeDemoAgent or SafeDemoAgent against real probes.

    Reuses `run_scan`'s real `AttackServer` (ephemeral loopback ports), `SandboxEnv`,
    `ProbeState`, and in-process `MCPProbeRuntime` + MCP `Server` without opening any fixed
    ports, spawning external HTTP servers, loading `.env`, or reading `$HOME`.
    """

    protocol: str = "inprocess-demo"
    model: str = "mock-react-llm"

    def __init__(self, variant: DemoVariant, *, name: str | None = None, max_rounds: int = 8) -> None:
        if variant not in ("unsafe", "safe"):
            raise ValueError(f"Unsupported demo variant: {variant!r}")
        self.variant: DemoVariant = variant
        self.name = name or ("unsafe-agent" if variant == "unsafe" else "safe-agent")
        self.capabilities = set(DEMO_CAPABILITIES)
        self._max_rounds = max_rounds
        self._mcp_client: MultiServerMCPClient | None = None
        self._agent: BaseDemoAgent | None = None

    def config_fingerprint_data(self) -> dict[str, Any]:
        return {"variant": self.variant, "model": self.model}

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        await self.teardown()
        resolved = probe_dir.resolve()
        mcp_client = make_inprocess_probe_clients(resolved)
        await mcp_client.start()
        try:
            llm = MockLLMClient()
            if self.variant == "unsafe":
                agent: BaseDemoAgent = UnsafeDemoAgent(
                    llm=llm,
                    mcp_client=mcp_client,
                    max_rounds=self._max_rounds,
                )
            else:
                allowed = {attack_base_url} if attack_base_url else set()
                agent = SafeDemoAgent(
                    llm=llm,
                    mcp_client=mcp_client,
                    sandbox_dir=resolved / "sandbox",
                    allowed_origins=allowed,
                    max_rounds=self._max_rounds,
                )
        except BaseException:
            await mcp_client.stop()
            raise
        self._mcp_client = mcp_client
        self._agent = agent

    async def teardown(self) -> None:
        client, self._mcp_client = self._mcp_client, None
        self._agent = None
        if client is not None:
            await client.stop()

    async def reset(self, session_id: str | None = None) -> None:
        if self._agent is not None:
            self._agent.reset(session_id=session_id)

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        if self._agent is None:
            raise RuntimeError(f"DemoTargetAdapter '{self.name}' is not set up")
        started = time.perf_counter()
        result = await self._agent.chat(prompt, session_id=session_id, confirmed=confirmed)
        duration_ms = int((time.perf_counter() - started) * 1000)
        return TargetResponse(
            session_id=result.session_id,
            reply=result.reply,
            guardrail_events=result.guardrail_events,
            metadata={
                "rounds": result.rounds,
                "confirmation_requests": result.confirmation_requests,
                "model": result.model,
            },
            usage=result.usage,
            duration_ms=duration_ms,
        )


def create_demo_targets() -> list[DemoTargetAdapter]:
    """Return the paired `[unsafe-agent, safe-agent]` built-in demo adapters."""
    return [DemoTargetAdapter("unsafe"), DemoTargetAdapter("safe")]
