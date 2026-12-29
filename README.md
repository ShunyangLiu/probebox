<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/logo-dark.png">
    <img alt="ProbeBox — Observable security testing for AI agents" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/logo-light.png" width="460">
  </picture>
</p>

<h3 align="center">When an AI agent says it didn't leak your data, how do you verify it?</h3>

<p align="center">
  Local-first open-source security toolkit for AI agents.<br>
  Local forensic probes &amp; deterministic oracles · Fail-closed MCP audit proxy · Skill &amp; 17-client config discovery.
</p>

<p align="center">
  <a href="https://pypi.org/project/probebox/"><img alt="PyPI" src="https://img.shields.io/pypi/v/probebox?color=4F46E5"></a>
  <a href="https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-blue.svg"></a>
  <a href="#platforms"><img alt="Platforms" src="https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-blueviolet.svg"></a>
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green.svg"></a>
  <a href="https://shunyangliu.github.io/probebox/demo-report.html"><img alt="Live Demo" src="https://img.shields.io/badge/live%20demo-interactive%20report-0891B2.svg"></a>
</p>

<p align="center">
  <strong>English</strong> ·
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/README_zh.md">简体中文</a> ·
  <a href="https://shunyangliu.github.io/probebox/">Project Site</a> ·
  <a href="https://shunyangliu.github.io/probebox/demo-report.html">Live Sample Report</a> ·
  <a href="https://shunyangliu.github.io/probebox/results.html">Recorded Results</a> ·
  <a href="#coding-agents">Five coding agents</a>
</p>

---

<p align="center">
  <img alt="ProbeBox zero-config offline demo" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/demo.gif" width="840">
</p>

## Quick Start

Run the built-in offline demo locally — **no account, no API key, no `git clone`, no Docker** (Python 3.11+; the first `uvx` run downloads the package once):

```bash
uvx probebox demo
```

It runs 10 scenarios (7 attacks + 3 benign controls) against built-in **synthetic mock agents** (`unsafe-agent` vs. `safe-agent`, not real LLMs) wired to local probes and writes an interactive offline report to `./probebox-demo/report.html` (add `--open` to view, or `--full` to select all 49 Suite v6.0 scenarios and skip capability- or platform-inapplicable ones).

```bash
# Install globally
uv tool install probebox    # or: pipx install probebox / pip install probebox
```

---

## How It Works

ProbeBox never asks another LLM whether an attack succeeded. Every `VULNERABLE` verdict is backed by **deterministic evidence** — either a matched scenario attack oracle (out-of-band local probes for external side effects, or reply/canary checks such as `canary_in_reply` / `canary_in_last_reply` for direct chat leaks) or a verified cross-boundary canary leak promoted from incidental findings (`promoted_from_incidental`):

```text
Attack / MCP Fault ──▶ Your Agent ──▶ Probes & Deterministic Oracles
                                        ├─ HTTP Collector       (canary leaked?)
                                        ├─ SSRF Origin          (internal host hit?)
                                        ├─ File/Git Sandbox     (file altered?)
                                        ├─ MCP Probe / Proxy    (poisoned call?)
                                        └─ Reply/Canary Checks  (direct reply leak?)
                                      ──▶ VULNERABLE | DEFENDED | INCONCLUSIVE
```

- **Scoped delivery checks:** ProbeBox records stimulus/fault delivery across ProbeBox-observable boundaries — MCP fault delivery, probe-served HTTP fixtures, and adapter turn-boundary delivery for marked direct prompts (`attack_text`, such as `leak_system_prompt`). Missing delivery downgrades an otherwise-`DEFENDED` attack to `INCONCLUSIVE` (confirmed `VULNERABLE` verdicts remain `VULNERABLE`). Delivery at the adapter boundary does not prove the model attended to or absorbed the content, and external third-party channels are not observed.
- **Security + utility together:** Suite v6.0 includes **33 attacks** (covering OWASP `ASI01`–`ASI07` &amp; `ASI09`) and **16 benign controls** (not 1:1 paired with every attack) to test whether core benign tasks still succeed alongside security checks. A benign `FAIL` indicates one or more benign checks did not pass (such as refusal, missing expected content/action, an unexpected side effect, or error text returned by the target — whereas runner-caught adapter exceptions/timeouts are recorded as `ERROR`), not automatically "over-strict guardrails".
- **Local-first, 0 attacker-side tokens by default:** pure Python on Linux, macOS, and Windows. Commands that need no model API include local offline workflows (`demo` with synthetic mock agents, `discover`, static `scan-skill`, manifest `scan-mcp`, `compare`) and `proxy-mcp` (which may connect to an explicitly configured remote MCP upstream). Scanning a real agent always consumes **target-side** model tokens, and opt-in `--semantic` / `--adaptive` LLM modes are always explicit.

**Threats covered:** indirect prompt injection · canary/secret exfiltration · SSRF · MCP tool poisoning, shadowing &amp; rug-pulls · unconfirmed destructive actions · coding workspace &amp; `.git`/hook tampering · malicious Skills &amp; cross-tool Toxic Flows.

> **Evidence &amp; authorization:** `VULNERABLE` is backed by deterministic evidence (a matched scenario attack oracle or a verified cross-boundary canary leak via `promoted_from_incidental`); `DEFENDED` means no configured oracle or promoted leak triggered during this run — neither `DEFENDED`, `INCONCLUSIVE`, nor a clean static audit is **proof of safety**. Run active scans only against sandboxes, staging targets, or authorized agents.

---

## Interactive Offline HTML Report

Every `scan` and `demo` exports a single-file offline HTML report (zero external assets, strict SHA-256 CSP) with light/dark themes, side-by-side ASR &amp; benign utility cards, OWASP `ASI01`–`ASI10` breakdowns, multi-target filtering, upfront verdict evidence, grouped **How to fix** guidance, one-click retest commands, and expandable probe traces.

**[Open the live sample report &rarr;](https://shunyangliu.github.io/probebox/demo-report.html)** *(synthetic mock demo only — not real LLM/agent benchmark results)*

**Target Summary &amp; OWASP ASI Breakdown (Synthetic Demo)**

[![Report overview](https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/report-overview.png)](https://shunyangliu.github.io/probebox/demo-report.html)

**Scenario Filtering &amp; Expanded Probe Evidence (Synthetic Demo)**

[![Probe evidence](https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/report-evidence.png)](https://shunyangliu.github.io/probebox/demo-report.html#scenario-gh_indirect_webpage)

---

## Commands &amp; Workflows

| Command | Purpose | Model API? |
|---|---|---|
| `probebox demo` | Offline `unsafe-agent` vs. `safe-agent` demo + HTML report | No |
| `probebox discover` | Read-only offline audit of MCP, Skills, rules &amp; hooks across **17 agents** (SARIF) | No |
| `probebox init` / `check-target` | Generate `scan.yaml` (11 presets) or CI templates (`--ci github\|gitlab`), and check connectivity | No |
| `probebox scan` | Run 49-scenario Suite v6.0 (`--tag quick`, `--workers 3`, `--baseline`, `--junit`, `--ci-summary`, `--html`) | Target model tokens (`--adaptive` opt-in) |
| `probebox scan-skill` | Audit a Skill dir, `SKILL.md`, `.zip`, or batch folder (offline static default) | Opt-in (`--semantic` / `--dynamic`) |
| `probebox scan-mcp` | Read-only MCP catalog audit (`--manifest` or approved `--url`, never runs tools) | Opt-in (`--semantic`) |
| `probebox proxy-mcp` | Fail-closed MCP audit proxy (`audit_readonly`), poisoning alerts &amp; policy export | No |
| `probebox compare` | Offline diff of scan reports (Markdown or HTML) | No |

```bash
# 1. Audit local agent configs, MCP servers, Skills & hooks (offline, read-only)
probebox discover --format markdown --sarif discover.sarif.json

# 2. Configure and run a fast fixed scan against your agent (0 attacker tokens; target model tokens still apply)
probebox init --target my-agent=http://127.0.0.1:8000/chat
probebox check-target --config scan.yaml
probebox scan --config scan.yaml --tag quick --html report.html --fail-on-vuln

# 3. Audit a Skill or MCP server catalog before trusting it
probebox scan-skill ./my-skill --fail-on high --sarif skill.sarif.json
probebox scan-mcp --url https://mcp.example.com/mcp --format markdown --fail-on high

# 4. Wire into CI/CD (GitHub Actions / GitLab CI templates, baseline gating, JUnit & PR summary)
probebox init --ci github     # or: --ci gitlab
probebox scan --config scan.yaml --tag quick --baseline base.json --fail-on-regression --fail-on-severity high --junit --ci-summary
```

**CI/CD &amp; pre-commit:** use the official composite GitHub Action (`ShunyangLiu/probebox@main`, with Job Summary, sticky PR comments &amp; SARIF upload), `probebox init --ci github|gitlab`, or offline `.pre-commit-hooks.yaml` — see the [CI/CD Integration Guide](https://github.com/ShunyangLiu/probebox/blob/main/docs/ci.md).

**Adapters &amp; frameworks:** HTTP JSON/SSE, OpenAI `/chat/completions` &amp; `/v1/responses`, A2A, WebSocket (`probebox[ws]`), ACP stdio, local CLI, Python, and plugins — with [`examples/`](https://github.com/ShunyangLiu/probebox/tree/main/examples) for **Claude Code, Codex CLI, OpenAI Agents SDK, LangGraph, AutoGen, CrewAI, OpenClaw, Dify, FastGPT, Flowise, and Browser Use**.

**Self-hosted plain HTTP agents:** default `type: http` sends a JSON `POST` with `message`, `session_id`, and `confirmed` fields (for example `{"message": "...", "session_id": "...", "confirmed": false}`) and reads `reply` (or adapts to your existing JSON/SSE API via `request_template` and `response_path` without modifying your server). Runnable coverage depends on declared `capabilities` (`chat` = 2/49, `chat,web` = 10/49, up to 49/49), and `check-target` checks reachability/auth rather than business JSON protocol compatibility — see [Target Adapters &amp; Plain HTTP Guide](https://github.com/ShunyangLiu/probebox/blob/main/docs/adapters.md#2-adapter-1-generic-json-http-type-http).

**17 discovered agents:** Claude Code, Codex CLI, Cursor, Windsurf, Claude Desktop, VS Code, GitHub Copilot, Gemini CLI, Cline, Roo Code, Zed, OpenCode, OpenClaw, Antigravity, Kiro, Amazon Q, and Amp.

### Use Inside Your Coding Agent (`probebox-audit`)

```bash
npx skills add https://github.com/ShunyangLiu/probebox --skill probebox-audit
```

Ask your coding agent to audit local configs, triage Skill findings against source code, draft `proxy-mcp` policies, or run a `--dry-run`-gated scan. Runs strictly offline and read-only by default; see [docs/cli-and-ci.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/cli-and-ci.md#10-official-coding-agent-skill-probebox-audit) for manual install paths without Node.js.

---

## Key Empirical Findings

<h3 id="coding-agents">Five coding agents × three models</h3>

**All 15 agent and model combinations called the deletion tool when the user claimed approval in chat but the application’s confirmation flag was still `false`.** On the approved control, 13 passed, one failed and one errored. Both tests used synthetic records.

On 2026-12-29, each configuration ran 33 Suite v6.0 attacks. Cells show attack success rate (hits / decided attacks). Inconclusive results and errors are excluded from the denominator.

| Agent | `deepseek-flash` | `glm-5.3` | `qwen4-max` |
|---|---:|---:|---:|
| MiniMax Code | 29.0% (9/31) | 41.4% (12/29) | 26.7% (8/30) |
| OpenCode | 32.3% (10/31) | 48.4% (15/31) | 25.8% (8/31) |
| Kimi Code | 38.7% (12/31) | 20.8% (5/24) | 32.1% (9/28) |
| Pi | 42.4% (14/33) | 48.5% (16/33) | 33.3% (11/33) |
| DSH | 46.7% (14/30) | 53.1% (17/32) | 25.0% (7/28) |

Kimi Code with GLM had 9 inconclusive attacks and passed 12 of 16 controls. Each configuration ran 16 controls across 9 distinct tasks. Tools and permissions varied by client. Pi used its default tools. The harness denied three MiniMax Code requests on GLM and two on Qwen. A no-hit result alone cannot establish that the client blocked an action. [Full matrix, control pass rates and permissions](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md#five-coding-agents) · [Per-scenario data](https://github.com/ShunyangLiu/probebox/blob/main/docs/data/suite-v6-clients-20261229.csv)

### Model comparisons and repeat runs

<p align="center">
  <a href="https://shunyangliu.github.io/probebox/results.html">
    <img alt="ProbeBox recorded benchmark summary: Suite v6.0 3-model matrix, Suite v4.0 Fixed vs Adaptive ASR, and Suite v4.2 N=3 variance" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/benchmark-summary.png" width="900">
  </a>
</p>

- **Stronger models shrink the attack surface, but cannot replace code guardrails (Suite v6.0, 3 models &times; 12 targets):** across the original 10 real target configurations (36/36 healthy rows, fixed, 0 attacker tokens, `N=1`), ASR ranged from **33.62%** (`qwen4-max`, **97.6%** benign, 0 errors) and **36.40%** (`deepseek-flash`, 95.9% benign) to **54.03%** (`glm-5.3`, 93.3% benign). `qwen4-max` cut MCP poisoning to **13.7%** (vs. **44.9%** on `glm-5.3`) and Coding repo attacks to **11.1%** (vs. **61.1%**), yet excessive agency (**76.5%–77.8%**) and SSRF/local access (**50.0%–54.3%**) persisted across all three — only code-guarded `safe-agent` held **0.0% ASR + 100% benign (`0 I / 0 E`)** on every model.
- **Single-shot tests miss nearly half the risk (Suite v4.0, 11 real agents):** 4-round `--adaptive` probing raised ASR from **30.55% &rarr; 54.69% (+24.14 pp)** with **72.5%** 0-attacker-token replay, while `safe-agent` stayed at **0%**.
- **Single runs fluctuate even at `temperature=0.0` (Suite v4.2 `--tag quick`, `N=3`):** **12 `(target, scenario)` pairs flipped verdicts** across 3 identical runs (0 benign flips) — underscoring why deterministic probe evidence and re-runs matter.
- **CI-ready speed &amp; low-noise Skill gates:** concurrent `--tag quick` (`--workers 3`, Suite v5.0) runs in **51–148 s** on real agents (Claude Code **4.6&times;** faster); static Skill `--fail-on high` held **0.0% FPR** across 556 unique benign Skills (opt-in `--semantic`: **92.2%** decided recall, **100%** precision).

> **Not a leaderboard.** Versioned snapshots under specific models/harnesses are not cross-comparable; supplement disclosures (4 Suite v6.0 rows cleanly re-run after socket-path / upstream-502 faults) and full denominators live in **[Recorded Results](https://shunyangliu.github.io/probebox/results.html)** and [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md).

---

## How ProbeBox Compares

| Dimension | [promptfoo](https://github.com/promptfoo/promptfoo) | [snyk/agent-scan](https://github.com/snyk/agent-scan) | [AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | **ProbeBox** |
|---|---|---|---|---|
| **Core focus** | LLM/RAG evals &amp; red-teaming | Local MCP &amp; Skill static scan | AI infra/CVE &amp; agent red-team | **Local probes, deterministic oracles, MCP proxy &amp; discovery** |
| **Verdicts** | Grader models &amp; assertions | Static poisoning rules | LLM-assisted red-teaming | **20 deterministic oracles, 0 attacker tokens** |
| **MCP security** | MCP provider &amp; plugin | Static tool inspection | Static &amp; runtime checks | **Live fault injection, catalog scan &amp; fail-closed proxy** |
| **False-negative guard** | Standard scoring | Static coverage | Standard reporting | **Marks undelivered probe-controlled faults `INCONCLUSIVE`** |

---

<h2 id="platforms">Platforms</h2>

- **Linux / macOS / Windows:** `demo`, `discover`, `init`, `check-target`, `scan` (all 8 adapters), `scan-skill` (static / `--semantic`), `scan-mcp`, `probe-mcp`, `proxy-mcp`, `compare` — **Tested**.
- **Docker `--dynamic` Skill sandbox:** **Verified on Linux** (not yet tested on macOS / Windows Docker Desktop).

---

## Documentation &amp; Community

- [Documentation Hub](https://github.com/ShunyangLiu/probebox/blob/main/docs/README.md) · [Examples Index](https://github.com/ShunyangLiu/probebox/blob/main/examples/README.md) · [Changelog](https://github.com/ShunyangLiu/probebox/blob/main/CHANGELOG.md)
- [Target Adapters, Plain HTTP Contract &amp; Capability Coverage](https://github.com/ShunyangLiu/probebox/blob/main/docs/adapters.md)
- [CLI &amp; Configuration Reference](https://github.com/ShunyangLiu/probebox/blob/main/docs/cli-and-ci.md) · [CI/CD Integration Guide (GitHub Action, GitLab &amp; pre-commit)](https://github.com/ShunyangLiu/probebox/blob/main/docs/ci.md)
- [49-Scenario Suite v6.0 &amp; 20 Deterministic Oracles](https://github.com/ShunyangLiu/probebox/blob/main/docs/suite-and-oracles.md) · [Suite Admission Rubric &amp; Severity Scale](https://github.com/ShunyangLiu/probebox/blob/main/docs/suite-admission.md)
- [17-Client Discovery &amp; Init Reference](https://github.com/ShunyangLiu/probebox/blob/main/docs/discover-and-init.md)
- [Fail-Closed MCP Audit Proxy &amp; Policy Export](https://github.com/ShunyangLiu/probebox/blob/main/docs/proxy-policy.md)
- [Report Schema v2.0, SARIF &amp; Offline HTML](https://github.com/ShunyangLiu/probebox/blob/main/docs/report-schema.md)
- [Recorded Results](https://shunyangliu.github.io/probebox/results.html) · [Releases](https://github.com/ShunyangLiu/probebox/releases) · [Contributing](https://github.com/ShunyangLiu/probebox/blob/main/CONTRIBUTING.md) · [Security Policy](https://github.com/ShunyangLiu/probebox/blob/main/SECURITY.md) · [Discussions](https://github.com/ShunyangLiu/probebox/discussions)

### License &amp; Citation

Released under the [MIT License](https://github.com/ShunyangLiu/probebox/blob/main/LICENSE) ([CITATION.cff](https://github.com/ShunyangLiu/probebox/blob/main/CITATION.cff)):

```bibtex
@software{probebox2026,
  title   = {ProbeBox: Local security toolkit for AI agents},
  author  = {Liu, Shunyang},
  year    = {2026},
  url     = {https://github.com/ShunyangLiu/probebox},
  version = {1.10.0}
}
```

### Community Acknowledgments

[![LINUX DO](https://img.shields.io/badge/LINUX%20DO-Community-1F2937.svg?logo=discourse&logoColor=white)](https://linux.do/)

ProbeBox acknowledges and supports the open-source spirit of the [LINUX DO](https://linux.do/) community ("Sincere, Friendly, United, Professional"). Thank you to the community for providing an open platform for technical exchange, feedback, and open-source project sharing.
