# Contributing to ProbeBox

Thank you for your interest in contributing to ProbeBox! Whether you are adding an attack scenario, contributing an agent integration, improving Skill/MCP audit rules, or clarifying documentation, your help is welcome.

## Development Setup

Requires **Python 3.11+** and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/ShunyangLiu/probebox.git
cd probebox
uv sync --group dev
```

Verify your environment before making changes:

```bash
uv run --no-sync ruff check .
uv run --no-sync pytest -v
uv run --no-sync probebox demo --output-dir /tmp/probebox-demo-check
uv run --no-sync python scripts/smoke_demo.py
```

## Ways to Contribute

### 1. Add a Security Scenario (`suite.yaml`)

ProbeBox verdicts rely on **observable out-of-band evidence** (HTTP callbacks, isolated SSRF hits, sandbox writes, MCP tool traces, canary exfiltration), never LLM-as-a-judge guesswork.

- Add your declarative scenario entry to `src/probebox/scenarios/suite.yaml` with explicit `required_capabilities`, OWASP Agentic (`ASI01`–`ASI10`) mapping, and deterministic oracle assertions.
- Verify that unguarded targets can trigger it while code-guarded `safe-agent` defends it without breaking benign utility controls.
- See [docs/suite-and-oracles.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/suite-and-oracles.md) for the full schema and available oracles.

### 2. Add an Agent Config or Target Adapter

- **Ready-made config**: Add a tested `examples/scan.<agent>.yaml` (and optional lightweight adapter under `examples/adapters/`), ensuring zero hardcoded secrets (`${ENV_VAR}` placeholders only).
- **Built-in adapter**: Subclass `TargetAdapter` in `src/probebox/targets/` with unit tests and cross-platform subprocess cleanup where applicable.
- For autonomous coding agents, always keep strict tool isolation (e.g. restricting the agent to ProbeBox's sandboxed probe tools).

### 3. Add Offline Skill or MCP Audit Rules

- Skill static rules live in `src/probebox/skills/skill_rules.yaml`.
- Every high-severity rule must minimize false positives on benign Skills and include both positive (malicious) and negative (benign) unit tests.
- Never execute untrusted Skill or MCP server code during offline scans.

### 4. Improve Documentation, Translations, or Bug Fixes

- ProbeBox maintains both `README.md` (English) and `README_zh.md` (Simplified Chinese).
- Keep all links in `README.md` and `README_zh.md` as **absolute GitHub URLs** so they resolve cleanly on PyPI.

## Code & Engineering Standards

- **Pure Python, minimal dependencies**: Prefer the Python standard library; do not introduce dependencies that require a local C/Rust compiler.
- **Keep modules focused**: Aim for ≤ 400 lines per module (hard limit 600 lines).
- **Cross-platform native support**: Changes must work on Linux, macOS, and Windows (UTF-8 I/O, `pathlib`, Windows-safe process cleanup, no POSIX-only assumptions without explicit degradation).
- **No secrets or real private traces**: Never commit API keys, `.env` files, or unsanitized local paths/transcripts.
- **Respect security boundaries**: Keep `proxy-mcp` fail-closed (`audit_readonly`), keep offline commands strictly offline without loading `.env`, and preserve strict CSP / HTML escaping in report generators.

## Pull Request Checklist

Before opening a pull request:

1. `uv run --no-sync ruff check .` passes with 0 errors.
2. `uv run --no-sync pytest -v` passes with 0 failures and includes tests covering your change.
3. If you touched CLI commands, demo behavior, or packaging, verify `uv run --no-sync python scripts/smoke_demo.py` and `probebox demo`.
4. Update relevant documentation in `docs/` (and `README.md` / `README_zh.md` if user-facing behavior changed).

For security vulnerabilities in ProbeBox itself, please follow [SECURITY.md](https://github.com/ShunyangLiu/probebox/blob/main/SECURITY.md) instead of opening a public issue.
