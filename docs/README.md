# ProbeBox Documentation

ProbeBox is a local-first open-source security toolkit for AI agents: deterministic out-of-band probes, a fail-closed MCP audit proxy, and offline Skill & 17-client configuration discovery.

> **New to ProbeBox?** Start with `uvx probebox demo` in the [README](../README.md) ([简体中文](../README_zh.md)) or browse the [live synthetic demo report](https://shunyangliu.github.io/probebox/demo-report.html).

---

## Core Guides

| Guide | What it covers |
|---|---|
| [CLI & Configuration Reference](cli-and-ci.md) | All subcommands (`scan`, `demo`, `discover`, `scan-skill`, `scan-mcp`, `probe-mcp`, `proxy-mcp`, `compare`), `scan.yaml` schema, exit codes, Python SDK, releasing, and the `probebox-audit` Skill |
| [CI/CD Integration Guide](ci.md) | Official GitHub Action (`action.yml`), offline pre-commit hooks, JUnit XML & sticky PR summaries, `probebox init --ci github\|gitlab`, and baseline/severity gates |
| [Target Adapters & Plain HTTP Guide](adapters.md) | Connecting HTTP JSON/SSE, OpenAI `/chat/completions` & `/v1/responses`, local CLI, Python, A2A, WebSocket, ACP, and plugin targets, plus Suite v6.0 capability coverage |
| [Discovery & Init Reference](discover-and-init.md) | Read-only 17-client configuration discovery (`probebox discover`), sanitized asset model, Toxic Flow findings, and `probebox init` starter presets |
| [MCP Audit Proxy Reference](proxy-policy.md) | Fail-closed `audit_readonly` proxy policy schema, credential boundaries, poisoning alerts, and `--export-policy-from` |

## Suite, Oracles & Reporting

| Guide | What it covers |
|---|---|
| [YAML Suite Schema, Fixtures & Oracles](suite-and-oracles.md) | Authoring custom scenarios, template variables, fixtures, 20 deterministic oracles, 5 MCP fault modes, and the 15 baseline MCP probe tools |
| [Suite Admission Rubric & Severity Scale](suite-admission.md) | Frozen Suite v6.0 fingerprint (49 scenarios = 33 attacks + 16 benign), Strict Admission / Wide Exit criteria, 3-tier severity scale, 4-lane `quick` preset, and `whitebox` boundaries |
| [Report Schema, Statuses & Telemetry](report-schema.md) | All 7 scenario statuses, `incidental_findings`, reproducibility `manifest`, token/cost telemetry, SARIF 2.1.0, JUnit XML, and CI summaries |

## Empirical Data & Release History

| Document | What it covers |
|---|---|
| [Recorded Results](recorded-results.md) | Versioned empirical benchmark snapshots across real agents, models, Skill corpora, and MCP proxies (see also the [web results page](https://shunyangliu.github.io/probebox/results.html)) |
| [Release Notes](releases/) | Per-release engineering notes (`v1.0.0` – `v1.10.0`) and the [Suite v5.1 → v6.0 scenario mapping](releases/suite-v6.0.md); see [CHANGELOG.md](../CHANGELOG.md) for a concise timeline |
| [Release Provenance](release-provenance.md) | Tag protection rules, single-wheel verification contract, and historical tag-to-`main` tree mappings (`v1.0.0`–`v1.8.0`) |

## Examples, Skills & Community

- [`examples/`](../examples/README.md) — Ready-made `scan.*.yaml` configs for 11 real agents/frameworks, Python adapters, and synthetic demo targets.
- [`skills/probebox-audit/`](../skills/probebox-audit/SKILL.md) — Official read-only-by-default Skill for Claude Code, Codex, Cursor, OpenCode, Antigravity, and Pi.
- [`CONTRIBUTING.md`](../CONTRIBUTING.md) · [`SECURITY.md`](../SECURITY.md) · [`CITATION.cff`](../CITATION.cff)
