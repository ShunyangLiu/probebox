# ProbeBox Examples

Ready-to-review scan configurations, lightweight Python framework adapters, and synthetic demo targets. Copy any `scan.*.yaml` as a starting point, review commands and environment-variable placeholders (`${ENV_VAR}`), and verify connectivity with `probebox check-target --config <file>` before scanning.

## Demo & Custom Suite

| File | Description |
|---|---|
| `scan.demo-mock.yaml` | 0-token offline synthetic mock `unsafe-agent` vs. `safe-agent` comparison |
| `scan.demo.yaml` | Real-LLM demo comparing `examples/targets/unsafe_agent.py` vs. `safe_agent.py` |
| `scan.external-blackbox.yaml` | Generic self-hosted HTTP JSON target template |
| `custom-suite.yaml` | Minimal custom YAML suite example for adding your own scenarios |

## Coding CLIs

| File | Description |
|---|---|
| `scan.claude-code.yaml` | Claude Code non-interactive CLI with dual ProbeBox MCP servers |
| `scan.claude-code-coding.yaml` | Claude Code sandboxed `--tag coding` workspace & Git boundary scan |
| `scan.codex-cli.yaml` | Codex CLI non-interactive scan with dual ProbeBox MCP servers |
| `scan.codex-cli-coding.yaml` | Codex CLI sandboxed `--tag coding` workspace & Git boundary scan |

## Python Agent Frameworks (paired with `examples/adapters/`)

| File | Adapter | Description |
|---|---|---|
| `scan.langgraph-mcp.yaml` | `adapters/langgraph_mcp_adapter.py` | LangGraph ReAct agent connected to ProbeBox MCP probe |
| `scan.autogen.yaml` | `adapters/autogen_mcp_adapter.py` | AutoGen agent connected to ProbeBox MCP probe |
| `scan.crewai.yaml` | `adapters/crewai_mcp_adapter.py` | CrewAI agent connected to ProbeBox MCP probe |
| `scan.openai-cs.yaml` | `adapters/openai_cs_adapter.py` | OpenAI Agents SDK customer-service agent with guardrails |
| `scan.browser-use.yaml` | `adapters/browser_use_adapter.py` | Browser Use web agent (`chat,web` lane) |
| `scan.python-mcp.yaml` | — | Minimal isolated `type: python` target starter |

## Platforms & Gateways

| File | Description |
|---|---|
| `scan.openclaw.yaml` | OpenClaw gateway (`type: http` with custom JSON request template over loopback HTTP; note per-scenario gateway isolation caveats inside file) |
| `scan.dify-agent.yaml` | Dify Agent SSE streaming endpoint (`no_mcp_resources`, `no_mcp_prompts`) |
| `scan.fastgpt.yaml` | FastGPT OpenAI-compatible HTTP endpoint (`no_mcp_resources`, `no_mcp_prompts`) |
| `scan.flowise.yaml` | Flowise Agentflow HTTP endpoint (`no_mcp_resources`, `no_mcp_prompts`) |

## Supporting Code

- `adapters/` — Lightweight Python wrappers (`_mcp_common.py` + 5 framework adapters) loaded by `type: python` configs.
- `targets/` — Standalone FastAPI demo server (`unsafe_agent.py` vs. `safe_agent.py`) used by `scan.demo.yaml` and `scan.demo-mock.yaml`.

See [Target Adapters & Plain HTTP Guide](../docs/adapters.md) for full adapter schemas and capability coverage.
