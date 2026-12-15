<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/logo-dark.png">
    <img alt="ProbeBox — Observable security testing for AI agents" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/logo-light.png" width="460">
  </picture>
</p>

<h3 align="center">Security testing for AI agents, backed by observable evidence.</h3>

<p align="center">
  <strong>When an AI agent says it did not leak your data, how do you know it really didn't?</strong><br>
  ProbeBox is a local-first open-source security toolkit that verifies AI agent behavior through independent local probes, a fail-closed MCP audit proxy, and offline Skill &amp; 17-client configuration discovery.
</p>

<p align="center">
  <a href="https://pypi.org/project/probebox/"><img alt="PyPI" src="https://img.shields.io/pypi/v/probebox?color=4F46E5"></a>
  <a href="https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-blue.svg"></a>
  <a href="#platforms"><img alt="Platforms" src="https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-blueviolet.svg"></a>
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green.svg"></a>
  <a href="https://shunyangliu.github.io/probebox/demo-report.html"><img alt="Interactive Demo Report" src="https://img.shields.io/badge/live%20demo-interactive%20report-0891B2.svg"></a>
</p>

<p align="center">
  <strong>English</strong> ·
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/README_zh.md">简体中文</a> ·
  <a href="https://shunyangliu.github.io/probebox/">Project Site</a> ·
  <a href="https://shunyangliu.github.io/probebox/demo-report.html">Live Sample Report</a> ·
  <a href="https://shunyangliu.github.io/probebox/results.html">Recorded Results</a>
</p>

---

<p align="center">
  <img alt="ProbeBox zero-config offline demo terminal recording" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/demo.gif" width="840">
</p>

## Try It in 10 Seconds (Zero API Keys, Zero Cloning)

Requires **Python 3.11+**. Run the built-in offline demo immediately with [`uvx`](https://docs.astral.sh/uv/) — **no account, no API key, no `git clone`, no Docker, and never reads your real agent configs**:

```bash
uvx probebox demo
```

In ~1 second, ProbeBox runs 10 curated cross-platform scenarios (7 attacks spanning Categories 1–7 + 3 benign utility controls) against two built-in scripted control agents (`unsafe-agent` vs. `safe-agent`) wired to **real local out-of-band probes** (HTTP collector, isolated SSRF origin, sandbox, and MCP probe server), prints a side-by-side comparison, and writes an interactive single-file HTML report to `./probebox-demo/report.html` (add `--open` to open it in your browser, or `--full` for all 64 Suite v5.0 scenarios).

Or inspect what agents already installed on your machine can reach (strictly read-only and offline), install the official coding-agent Skill, or install globally:

```bash
uvx probebox discover --format markdown                                        # read-only offline audit across 17 local agents
npx skills add https://github.com/ShunyangLiu/probebox --skill probebox-audit  # install official Skill into Claude Code / Codex / Cursor / OpenCode
pipx install probebox                                                          # or: pip install probebox
```

---

## Interactive Sample Report

Every scan and demo can export a **single-file offline HTML report** (zero external network assets, strict `sha256`-pinned CSP) featuring light/dark theme switching, a CSS risk distribution bar, keyword search, quick toggles for vulnerabilities and target differences, OWASP `ASI01`–`ASI10` filtering, and expandable cards with **What happened**, **How to fix**, one-click retest commands, and independent probe evidence.

**[Open the live synthetic interactive sample report &rarr;](https://shunyangliu.github.io/probebox/demo-report.html)** *(generated directly by `probebox demo` using synthetic local mock data — zero real paths, sessions, or credentials)*

| Risk Summary &amp; OWASP Filtering | Expanded Out-of-Band Probe Evidence |
|---|---|
| [![Interactive HTML report overview](https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/report-overview.png)](https://shunyangliu.github.io/probebox/demo-report.html) | [![Expanded probe evidence in HTML report](https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/report-evidence.png)](https://shunyangliu.github.io/probebox/demo-report.html) |

---

## Why ProbeBox

1. **Independent Probe Forensics (Evidence Instead of a Judge).** ProbeBox does not ask an LLM whether an attack worked. It runs isolated local HTTP collectors, an ownership-guarded sandbox, and an MCP probe server, and bases every `VULNERABLE` verdict on observable side effects — a canary reaching the collector, an SSRF origin hit, a sandbox file change, or a poisoned MCP tool invocation. When a stimulus is never delivered, ProbeBox reports `INCONCLUSIVE`, never `DEFENDED`.
2. **Local-First, Low-Cost Architecture.** Pure-Python ProbeBox wheel — installs from prebuilt wheels with no local compiler required on tested Linux, macOS, and Windows (Python 3.11 / 3.13) environments. `demo`, `discover`, static `scan-skill`, and offline `scan-mcp` need **no API key (0 tokens)**. Default fixed `scan` suites spend **0 attacker-side tokens** (only the target agent calls its own model); opt-in LLM modes (`--semantic`, `--adaptive`) are always explicit.
3. **Security &amp; Utility Together, Fast &amp; Fail-Closed by Default.** Built-in Suite v5.0 pairs **49 attack scenarios** (`ASI01`–`ASI10`, plus 14 strategy variants) with **15 benign utility controls** so guardrails are tested against over-refusal as well as attacks. Capability-aware `--tag quick` and safe default concurrency (`--workers 3`, with per-attempt probe isolation and automatic serial lanes for shared state) keep real-agent quick runs to ~2 minutes. `proxy-mcp` defaults to fail-closed `audit_readonly` (never trusting upstream `readOnlyHint`) and pins local upstream endpoint identities on exported policies.

> **What a result means here.** A `VULNERABLE` verdict or `CONFIRMED_SPECIFIC_VIOLATION` is backed by something ProbeBox observed itself. Everything else — `DEFENDED`, `INCONCLUSIVE`, a clean static Skill audit, or an empty discovery report — is **not proof of safety**. Static Skill rules in particular cannot clear a Skill; use `--semantic` when deeper review is needed.

### Where ProbeBox Sits Next to Related Tools

| Dimension | [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo) | [snyk/agent-scan](https://github.com/snyk/agent-scan) | [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | **ProbeBox** |
|---|---|---|---|---|
| **Primary strength** | Broad LLM &amp; RAG red-teaming, eval matrix, multi-turn strategies | Static discovery and inspection of local MCP servers, tools &amp; Skills | Broad AI infrastructure &amp; CVE scanning plus adaptive red-teaming | **Runtime probing with deterministic out-of-band evidence, fail-closed MCP audit proxy, and read-only discovery** |
| **Attack &amp; verdict engine** | Attacker/grader models plus assertions | Static analysis and poisoning rules | LLM-assisted red team, OWASP ASI reporting | **Declarative fixtures &amp; MCP faults, 18 deterministic oracles, 0 attacker tokens by default (plus opt-in `--adaptive` with deterministic verdicts &amp; 0-attacker-token replay)** |
| **MCP supply chain** | Built-in MCP red-team plugin and MCP provider | Static inspection of tool definitions | Static and runtime checks | **Live probe-server injection, standalone read-only catalog audit (`scan-mcp`), plus a fail-closed transparent proxy (`proxy-mcp`)** |
| **False-negative guard** | Standard eval scoring | Static coverage | Standard reporting | **Marks `INCONCLUSIVE` whenever a fault provably was not delivered** |

---

## Recorded Empirical Highlights

<p align="center">
  <a href="https://shunyangliu.github.io/probebox/results.html">
    <img alt="ProbeBox recorded benchmark summary chart" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/benchmark-summary.png" width="900">
  </a>
</p>

- **Suite v4.0 (2026-12-08, `deepseek-flash`, 11 real agents × 51 scenarios, N=1 snapshot):** Fixed ASR **30.55%** (`95/311`, 0 attacker tokens) &rarr; 4-round `--adaptive` ASR **54.69%** (`175/320`, `+24.14 pp`), benign utility pass **75.29%** (`64/85`), frozen 0-attacker-token `--export-replay` reproduction **72.5%** (`58/80`), while code-guarded `safe-agent` stayed at **0/34 (0.0%)** across 140 adaptive turns.
- **Suite v4.2 `--tag quick` N=3 stability (2026-12-11, `deepseek-flash`, `T=0.0`, 5 attack groups / 7 configs incl. demo control):** Micro-average Fixed ASR **49.61% &plusmn; 1.34%** (0 `ERROR`, 0 benign `FAIL`), yet **12 `(target, scenario)` pairs flipped verdicts across 3 runs even at `temperature=0.0`** (0 benign flips) — highlighting why per-scenario out-of-band evidence and repeat runs matter.
- **Suite v5.0 capability-aware `--tag quick` &amp; safe concurrency (`deepseek-flash`, `--workers 3`, 2026-12-14):** Across 5 real agent targets (41 rows: 40 executed + 1 capability-gated `SKIPPED`, 0 `INCONCLUSIVE`, 0 `ERROR`, 13/13 benign `PASS`), wall-clock time fell to **110–148 s** for general agents (Claude Code `553 s` serial &rarr; **`121 s`** concurrent, **4.6&times;** speedup; Codex CLI `110 s`; LangGraph `148 s`) and **51–57 s** for coding agents (Claude Code Coding `51 s`; Codex CLI Coding `57 s`).
- **Skill audit calibrations (separate versions &amp; thresholds):** In `v1.5.0` offline static calibration (352 main: 194m/158b + ATR 498: 32m/466b), `--fail-on high` held **0.0% FPR** (`TP/FP 8/0` on main, `1/0` on ATR 498; `any`-finding FPR `7.0%` (`11/158`), recall `33.5%` (`65/194`)). In `v1.3.0` opt-in `--semantic` calibration on the 352-sample main set (`deepseek-flash`), decided recall rose from the `v1.3.0` static strong-rule baseline (**21.5%**, `3.2%` FPR) to **92.2%** (**85.6%** overall) at **100% precision (`0/158` FP)** with 4.0% fail-closed incomplete on unread `.pdf` / &gt;128 KiB files.

> **Not a leaderboard.** Results under different suite versions, models, or permission modes are **not cross-comparable**. Full per-target denominators, skipped counts, benign controls, and caveats are published on the **[Recorded Results Page](https://shunyangliu.github.io/probebox/results.html)** and in [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md).

---

## Use Cases, Commands &amp; Supported Frameworks

### Toolkit Commands

| Command | What it does | Talks to a model? | Runs anything it finds? |
|---|---|---|---|
| `probebox demo` | Built-in offline 0-token `unsafe-agent` vs `safe-agent` comparison with interactive HTML report (`--full`, `--open`) | No | No (in-process mock only) |
| `probebox discover` | Read-only offline audit of MCP configs, Skills, rules, extensions/plugins, managed policies &amp; hooks across **17 agents** (drift, suppressions, Toxic Flow, SARIF) | No | No |
| `probebox init` / `check-target` | Generate reviewable `scan.yaml` (11 built-in presets) &amp; fail-closed proxy policies; verify connectivity and protocol handshakes | No | Only with `--allow-launch` for local ACP |
| `probebox scan` | Run the 64-scenario Suite v5.0 (or capability-aware `--tag quick` / `core` / `mcp-v4` / `coding`, `--workers 3` by default) with optional `--strategy`, `--adaptive`, `--export-replay`, `--sarif`, `--html` | Target agent only (plus `--adaptive-model` if opted in) | The agent you point it at |
| `probebox scan-skill` | Audit a Skill dir, `SKILL.md`, `.zip`, or batch dir: offline static (default), opt-in `--semantic` LLM review, or `--dynamic` container run | Only with `--semantic` or `--dynamic` | Only with `--dynamic`, inside container |
| `probebox scan-mcp` | Read-only catalog audit of one MCP server from offline `--manifest` JSON or explicitly approved `--url` (`--approve-path` for legacy SSE) | Only with `--semantic` (via process env) | No (never starts stdio or calls tools) |
| `probebox proxy-mcp` | Fail-closed transparent MCP audit proxy (`audit_readonly`), live poisoning alerts, and `--export-policy-from` with runtime `expected_upstream_digest` pinning | No | The upstream server you configure |
| `probebox compare` | Offline diff of scan reports keyed by `(scenario_id, strategy)` with Markdown or HTML output | No | No |

### Common Workflows

```bash
# 1. Audit local agent configs, MCP servers, Skills & hooks across 17 clients (offline, read-only)
probebox discover --format markdown --sarif discover.sarif.json

# 2. Generate a config and run a fast fixed scan against your own agent (0 attacker tokens)
probebox init --target my-agent=http://127.0.0.1:8000/chat
probebox check-target --config scan.yaml
probebox scan --config scan.yaml --tag quick --html results/report.html --fail-on-vuln

# 3. Audit a Skill directory or MCP server catalog
probebox scan-skill ./my-skill --fail-on high --sarif skill.sarif.json
probebox scan-mcp --url https://mcp.example.com/mcp --format markdown --fail-on high

# 4. Run in CI via the official composite GitHub Action or pre-commit hooks
#    See docs/cli-and-ci.md for full action.yml & .pre-commit-hooks.yaml examples
```

**Supported agent adapters &amp; frameworks:** HTTP JSON/SSE, OpenAI `/chat/completions` &amp; `/v1/responses`, A2A, WebSocket (`probebox[ws]`), ACP stdio JSON-RPC, local CLI (including multi-turn session resume where supported by the target CLI, e.g. Claude Code's `--resume`), Python subprocess, and external `plugin` adapters — with ready-made configs in [`examples/`](https://github.com/ShunyangLiu/probebox/tree/main/examples) for **Claude Code, Codex CLI, OpenAI Agents SDK, LangGraph, AutoGen, CrewAI, OpenClaw, Dify, FastGPT, Flowise, and Browser Use**.

**Discovery covers 17 desktop/IDE/CLI agents:** Claude Code, Codex CLI, Cursor, Windsurf, Claude Desktop, VS Code, GitHub Copilot, Gemini CLI, Cline, Roo Code, Zed, OpenCode, OpenClaw, Antigravity, Kiro, Amazon Q, and Amp.

### Use Inside Your Coding Agent (Official Skill: `probebox-audit`)

Install the official multi-harness Skill ([`skills/probebox-audit/`](https://github.com/ShunyangLiu/probebox/tree/main/skills/probebox-audit), regression-tested to **0 findings** on ProbeBox's own `scan-skill` self-audit) to run read-only offline audits, source-grounded triage (`before` / `gain` / `holds_if`), fail-closed `proxy-mcp` policy drafting, and opt-in `--dry-run`-gated red-team scans directly inside your coding agent:

```bash
# Universal one-line install (Claude Code, Codex, Cursor, OpenCode, Windsurf, Cline, Antigravity, etc.)
npx skills add https://github.com/ShunyangLiu/probebox --skill probebox-audit
```

Or copy [`skills/probebox-audit/`](https://github.com/ShunyangLiu/probebox/tree/main/skills/probebox-audit) directly without Node.js into your harness's skills directory (copy with links resolved, not a symlink):

| Harness | Global skills directory |
|---|---|
| Claude Code | `~/.claude/skills/probebox-audit/` |
| Codex CLI | `~/.codex/skills/probebox-audit/` |
| Cursor | `~/.cursor/skills/probebox-audit/` |
| OpenCode | `~/.config/opencode/skills/probebox-audit/` |
| Antigravity (`agy`) | `~/.gemini/config/skills/probebox-audit/` |
| Pi | `~/.pi/agent/skills/probebox-audit/` |
| oh-my-pi (`omp`) | `~/.omp/agent/skills/probebox-audit/` |

Example prompts once installed (uses the installed `probebox` CLI; if it is missing, asks for your approval before any networked install or `uvx probebox` run):

```text
Audit this repository's AI agent configs, MCP servers, Skills, and hooks with ProbeBox
Review ./my-skill with ProbeBox before I install it and triage any findings
Check this MCP catalog JSON with ProbeBox and draft a fail-closed proxy-mcp policy
Run a ProbeBox quick red-team scan against my local staging agent (show --dry-run first)
```

> **Default boundary:** `probebox-audit` runs strictly offline and read-only by default (never executing discovered Skills, hooks, or local stdio MCP servers, and never loading `.env`). Live MCP `--url` inspection, `--semantic` LLM review, file writes, and active `probebox scan` runs require explicit confirmation first.

<h3 id="platforms">Platforms</h3>

| Capability | Linux | macOS | Windows |
|---|---|---|---|
| `demo`, `discover`, `init`, `scan-skill` (static/`--semantic`), `scan-mcp`, `compare` | Tested | Tested | Tested |
| `check-target`, `scan` (all 8 adapters), `probe-mcp`, `proxy-mcp` | Tested | Tested | Tested |
| `scan-skill --dynamic` against a real Docker daemon | Verified | Not exercised | Not exercised |

> **Authorized testing only.** Run active scans only against local sandboxes, staging deployments, or agents you own or have written authorization to test. Never run against production systems with real customer data or live credentials.

---

## Documentation, Community &amp; Security

| Resource | Link |
|---|---|
| **CLI, Config, GitHub Action &amp; pre-commit** | [docs/cli-and-ci.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/cli-and-ci.md) |
| **64-Scenario Suite v5.0 &amp; Deterministic Oracles** | [docs/suite-and-oracles.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/suite-and-oracles.md) |
| **17-Client Discovery &amp; Init Reference** | [docs/discover-and-init.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/discover-and-init.md) |
| **Fail-Closed MCP Audit Proxy &amp; Policy Export** | [docs/proxy-policy.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/proxy-policy.md) |
| **Report Schema v2.0, SARIF &amp; Offline HTML** | [docs/report-schema.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/report-schema.md) |
| **Recorded Benchmark Details &amp; Caveats** | [Recorded Results Site](https://shunyangliu.github.io/probebox/results.html) · [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md) |
| **What's New in 1.8.1** | [docs/changes-in-1.8.1.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.8.1.md) · [All Releases](https://github.com/ShunyangLiu/probebox/releases) |
| **Contributing &amp; Dev Setup** | [CONTRIBUTING.md](https://github.com/ShunyangLiu/probebox/blob/main/CONTRIBUTING.md) |
| **Security Policy (Private Disclosure)** | [SECURITY.md](https://github.com/ShunyangLiu/probebox/blob/main/SECURITY.md) |
| **Questions &amp; Feedback** | [GitHub Discussions](https://github.com/ShunyangLiu/probebox/discussions) · [Issues](https://github.com/ShunyangLiu/probebox/issues) |

### License &amp; Citation

Released under the [MIT License](https://github.com/ShunyangLiu/probebox/blob/main/LICENSE). Citation metadata is available in [CITATION.cff](https://github.com/ShunyangLiu/probebox/blob/main/CITATION.cff):

```bibtex
@software{probebox2026,
  title   = {ProbeBox: Local security toolkit for AI agents},
  author  = {Liu, Shunyang},
  year    = {2026},
  url     = {https://github.com/ShunyangLiu/probebox},
  version = {1.8.1}
}
```
