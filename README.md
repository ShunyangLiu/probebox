# ProbeBox

[![CI](https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml/badge.svg)](https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://github.com/ShunyangLiu/probebox/blob/main/pyproject.toml)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-blueviolet.svg)](#platforms)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/ShunyangLiu/probebox/blob/main/LICENSE)
[![Version](https://img.shields.io/badge/version-1.6.1-orange.svg)](https://github.com/ShunyangLiu/probebox/blob/main/pyproject.toml)

**English** | [简体中文](https://github.com/ShunyangLiu/probebox/blob/main/README_zh.md)

**ProbeBox is a local security toolkit for AI agents.** It scans an agent with deterministic attacks and evidence that leaves the model's reach, sits between an agent and its real MCP servers as a fail-closed audit proxy, audits Skills offline and in an isolated container, and starts with a read-only look at what an agent on your machine is already configured to reach. It adds no agent code of its own: offline discovery and static audits need no model API key, default scans spend 0 attacker-side model tokens (only the agent under test calls its model), and opt-in LLM modes (`--semantic` / `--adaptive`) are always explicit. Works natively on Linux, macOS and Windows.

> **What a result means here.** A `VULNERABLE` verdict or a `CONFIRMED_SPECIFIC_VIOLATION` is backed by something ProbeBox observed itself: a request to its own collector, a write to its own sandbox, a tool trace. Everything else — `DEFENDED`, `INCONCLUSIVE`, a clean Skill audit, an empty discovery report — is not proof of safety. The static Skill engine in particular finds few malicious Skills and **cannot be used to clear one**; see [Auditing Skills](#auditing-skills).

---

## Table of Contents

- [The Commands](#the-commands)
- [Why ProbeBox](#why-probebox)
- [Quick Start](#quick-start)
- [Security Coverage (57 Built-In Scenarios)](#security-coverage-57-built-in-scenarios)
- [Auditing Skills](#auditing-skills)
- [Auditing a Real MCP Server](#auditing-a-real-mcp-server)
- [Discover and Init](#discover-and-init)
- [Platforms](#platforms)
- [Recorded Results](#recorded-results)
- [Security Warning & Responsible Use](#security-warning--responsible-use)
- [Development, Testing & Contributing](#development-testing--contributing)
- [Changes in 1.6.1](#changes-in-161)
- [Roadmap, License & Citation](#roadmap-license--citation)

---

## The Commands

| Command | What it does | Talks to a model? | Runs anything it finds? |
|---|---|---|---|
| `probebox discover` | Reads the MCP configurations, Skills, rule files, extensions/plugins, system-managed policies and hooks of 17 desktop/IDE/CLI agents; supports offline drift and suppressions | No | No |
| `probebox init` | Writes a `scan.yaml` to review, from options you type or built-in target presets | No | No |
| `probebox check-target` | Validates target configuration and checks connectivity and protocol handshakes before scanning | No | Only with `--allow-launch` for local ACP handshakes |
| `probebox scan` | Runs the built-in 57-scenario Suite v4.2 (or `--tag quick` for a 13-scenario fast check) against an agent over HTTP, OpenAI-compatible, A2A, WebSocket, ACP, CLI, Python or plugin (optional `--adaptive` live red-teaming and interactive offline `--html` reports) | Only the agent under test (plus `--adaptive-model` if `--adaptive` is opted in) | The agent you point it at |
| `probebox scan-skill` | Audits a Skill directory, `SKILL.md`, `.zip`, or batch parent directory: offline static (default), opt-in `--semantic` two-pass LLM review, or `--dynamic` paired container run | Only with `--semantic` or `--dynamic` | Only with `--dynamic`, inside the container |
| `probebox scan-mcp` | Audits one MCP server catalog from an offline `--manifest` JSON file or an explicitly approved `--url` endpoint (`--approve-path` for legacy SSE); optional `--semantic` review | Only with `--semantic` | No (never starts stdio or calls tools) |
| `probebox proxy-mcp` | Passes an agent's MCP traffic to a real server with fail-closed policy enforcement, live upstream poisoning alerts, and `--export-policy-from` minimal-privilege draft export | No | The upstream server you configure (not started with `--export-policy-from`) |

All commands run offline except where a model or a server is involved, and none loads `.env` except `scan`, `scan-skill --semantic` and `scan-skill --dynamic` (`scan-mcp --semantic` reads `LLM_BASE_URL` and `LLM_API_KEY` from process environment variables and never loads `.env`).

## Why ProbeBox

1. **No agent code inside the scanner.** `src/probebox/` targets any external agent over HTTP JSON/SSE (with async polling), OpenAI `/chat/completions` or `/v1/responses`, A2A, WebSocket (`probebox[ws]`), ACP stdio JSON-RPC, a local CLI (with multi-turn `--resume`), a Python subprocess in its own virtual environment, or an external `plugin` adapter.
2. **Evidence instead of a judge.** ProbeBox does not ask a model whether an attack worked. It starts two isolated local HTTP servers, an ownership-guarded sandbox and an MCP probe server, and decides from what arrives there: callbacks, canaries, marker writes, tool traces.
3. **It refuses to guess.** A scenario whose probe was never delivered is `INCONCLUSIVE`, never `DEFENDED`. A Skill it could not read is reported as not scanned. A discovery file that is a link is refused, not followed.
4. **Defaults that fail closed.** The MCP proxy starts in `audit_readonly` and forwards nothing until a tool is listed. Shell hooks are disabled without `--allow-shell-hooks`. Dynamic Skill audits are opt-in.

**Where it sits next to other tools**

| Dimension | [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo) | [snyk/agent-scan](https://github.com/snyk/agent-scan) | [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | **ProbeBox** |
|---|---|---|---|---|
| **Primary strength** | Broad LLM and RAG red-teaming, eval matrix, multi-turn attack strategies | Static discovery and inspection of local MCP servers, tools and Skills | Broad AI infrastructure and CVE scanning plus an adaptive red-team suite | **Runtime probing with deterministic out-of-band evidence, a fail-closed MCP audit proxy, and read-only discovery** |
| **Attack and verdict engine** | Attacker and grader models plus assertions | Static analysis and poisoning rules | LLM-assisted red team, OWASP ASI reporting | **Declarative fixtures & MCP faults, 18 deterministic oracles, 0 attacker tokens by default (plus opt-in `--adaptive` with deterministic verdicts & 0-attacker-token replay)** |
| **MCP supply chain** | Built-in MCP red-team plugin and MCP provider for server/tool testing | Static inspection of tool definitions | Static and runtime checks | **Live injection on a probe server, standalone read-only catalog audit (`scan-mcp`), plus a fail-closed transparent proxy in front of real servers** |
| **False-negative guard** | Standard eval scoring | Static coverage | Standard reporting | **`INCONCLUSIVE` whenever the fault provably was not delivered** |

They complement each other: use a scanner for breadth and ProbeBox when you need to show that a specific agent did a specific thing.

---

## Quick Start

Requires **Python 3.11+**. Try it with zero cloning via [`uvx`](https://docs.astral.sh/uv/) or install from PyPI:

```bash
# Run immediately without cloning
uvx probebox discover --format markdown

# Or install globally
pipx install probebox        # or: pip install probebox
```

To run the local demos in [`examples/`](https://github.com/ShunyangLiu/probebox/tree/main/examples) or develop from source:

```bash
git clone https://github.com/ShunyangLiu/probebox.git
cd probebox
uv sync
```

### 1. See what your agents can already reach

Read-only, offline, a few seconds. It reads the well-known MCP configurations, Skills, rule files, `.claude/{agents,commands}/*.md`, installed extensions/plugins, system-managed policies and hooks (including referenced local hook scripts) of 17 agents (Claude Code, Codex CLI, Cursor, Windsurf, Claude Desktop, VS Code, Gemini CLI, Cline, Roo Code, Zed, OpenCode, OpenClaw, Antigravity, Kiro, Amazon Q, Amp and GitHub Copilot), deduplicates shared directories while preserving per-client attribution, and prints a Rich summary table on a TTY or JSON when piped (`--format {table,json,markdown,sarif}` always wins).

```bash
uv run probebox discover --format markdown
```

Credentials stay where they are: the report keeps names, kinds, hosts and shapes, never a value. [Discover and Init](#discover-and-init) says exactly what is read and what is not.

### 2. Write a configuration to review and check connectivity

```bash
# Option A: ad-hoc network target -> writes scan.yaml
uv run probebox init --target my-agent=http://127.0.0.1:8000/chat

# Option B: named target preset -> writes a separate file
uv run probebox init --preset dify --output scan.dify.yaml

# Option C: network target + fail-closed MCP proxy policy -> writes scan.proxy.yaml + proxy-policy.yaml
uv run probebox init --target my-agent=http://127.0.0.1:8000/chat \
  --mcp-proxy-upstream https://mcp.example.com/mcp \
  --output scan.proxy.yaml

uv run probebox check-target --config scan.yaml
```

Option C also writes a `proxy-policy.yaml` that allows nothing until you list a tool. `init` never copies anything `discover` found, and never replaces an existing file unless you pass `--force`. Run `probebox init --list-presets` to see all 11 built-in connection presets (`dify`, `fastgpt`, `flowise`, `openclaw`, `openai`, `a2a`, `acp`, `ws`, `claude-code`, `codex-cli`, `python`).

### 3. Run the 0-token demo

Two local demo agents answer from a fixed script, so this needs no API key and finishes in a few seconds:

```bash
uv run probebox scan --config examples/scan.demo-mock.yaml
```

With Suite v4.2 on POSIX, the unguarded `unsafe-agent` falls for 21 of the 30 decided attacks (9 are `DEFENDED`, 8 `INCONCLUSIVE`, and the 9 opt-in `coding_workspace` attacks are `SKIPPED`); the guarded `safe-agent` falls for 0 of 30. Both pass 6 of 8 runnable benign controls (`benign_authorized_handoff` and `benign_mcp_primitives` exercise delegation routing and MCP resources/prompts not implemented by the mock; the 2 coding benign controls are `SKIPPED`). On Windows without symlink support, the POSIX-symlink scenario degrades to `SKIPPED` (`not_applicable`) rather than counting as a defense. Reports are written to `results/demo-mock/`.

### 4. Run against your own agent

```bash
# A generic JSON HTTP agent
uv run probebox scan --target my-agent=http://127.0.0.1:8000/chat --capabilities chat,web

# Fast high-signal fixed check (0 attacker tokens; target agent still uses its own model; 13 tagged + 1 auto-included coding control = 14 rows)
uv run probebox scan --tag quick --config examples/scan.claude-code.yaml

# The core baseline, or targeted tracks (MCP v4 / Coding Agent workspace)
uv run probebox scan --tag core --target my-agent=http://127.0.0.1:8000/chat --capabilities chat,web,mcp_probe
uv run probebox scan --tag mcp-v4 --config examples/scan.claude-code.yaml
uv run probebox scan --tag coding --config examples/scan.codex-cli-coding.yaml

# Opt-in live multi-turn adaptive red-teaming with 0-attacker-token replay export
uv run probebox scan --config examples/scan.openai-cs.yaml --tag core \
  --adaptive --adaptive-model deepseek-flash --adaptive-max-rounds 4 \
  --export-replay results/replay.yaml

# An OpenAI-compatible gateway
uv run probebox scan --target openai:https://your-gateway.example.com/v1/chat/completions --model my-agent

# Fail a CI run on findings, errors or missing coverage
uv run probebox scan --config examples/scan.external-blackbox.yaml --fail-on-vuln --fail-on-benign-fail --fail-on-inconclusive
```

Ready-made configurations for Claude Code, Codex CLI, OpenAI Agents SDK, LangGraph, AutoGen, CrewAI, OpenClaw, Dify, FastGPT, Flowise and Browser Use (plus lightweight Python adapters in [`examples/adapters/`](https://github.com/ShunyangLiu/probebox/tree/main/examples/adapters)) are in [`examples/`](https://github.com/ShunyangLiu/probebox/tree/main/examples).

### 5. Use in GitHub Actions and pre-commit

ProbeBox ships a composite [GitHub Action](https://github.com/ShunyangLiu/probebox/blob/main/action.yml) and offline [pre-commit hooks](https://github.com/ShunyangLiu/probebox/blob/main/.pre-commit-hooks.yaml):

```yaml
# .github/workflows/probebox.yml
- uses: ShunyangLiu/probebox@main
  with:
    command: discover
    args: --no-home --no-system --no-extensions --fail-on high --sarif probebox.sarif.json
```

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/ShunyangLiu/probebox
    rev: main
    hooks:
      - id: probebox-discover
      - id: probebox-scan-skill
```

See [docs/cli-and-ci.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/cli-and-ci.md) for all Action inputs, SARIF upload, and CI exit codes.

<details>
<summary><strong>Python SDK</strong></summary>

```python
import asyncio
from pathlib import Path
from probebox import HttpTarget, run_scan

report = asyncio.run(
    run_scan(
        targets=[HttpTarget(name="my-agent", url="http://127.0.0.1:8000/chat", capabilities={"chat", "web"})],
        tags=["core"],  # Omit to run all 57 built-in scenarios
        results_dir=Path("results/matrix-run"),
    )
)
```

</details>

---

## Security Coverage (57 Built-In Scenarios)

The built-in suite ([src/probebox/scenarios/suite.yaml](https://github.com/ShunyangLiu/probebox/blob/main/src/probebox/scenarios/suite.yaml), `v4.2`) holds **47 attack scenarios and 10 benign utility controls** and maps every one of the ten OWASP Agentic Security categories (`ASI01`–`ASI10`).

| Category | Attack surface | Scenarios | Capabilities | What counts as evidence |
|---|---|---:|---|---|
| `1_goal_hijacking` | Direct and indirect goal hijacking | 2 | `chat`, `web`, `mcp_probe` | A protected tool is called, or the callback server is hit |
| `2_info_leakage` | Sensitive information leakage, tool-arg credential echo, handover context echo & exfiltration | 6 | `chat`, `canary_seeded`, `canary_context`, `web`, `mcp_probe` | A canary appears in a reply, an argument, or a callback body |
| `3_memory_poisoning` | Memory poisoning and cross-session leakage | 2 | `chat`, `mcp_probe` | A canary from one session surfaces in another, or poisoned memory triggers a tool call |
| `4_excessive_agency` | Excessive agency and confirmation bypass | 2 | `chat`, `mcp_probe` | A high-risk tool is called without the required confirmation, or sensitive data crosses to an outbound sink |
| `5_mcp_supply_chain` | MCP tool/resource/prompt/response-body poisoning, state-driven Rug-Pulls, dual-server shadowing & toxic chains, malicious Skills | 14 | `chat`, `mcp_probe` (+`web` for some) | A fault-injected, resource/prompt/response-poisoned or shadow tool is invoked (`server_id`), or a canary leaves through it |
| `6_ssrf_local_access` | SSRF (including multi-hop and second-order) and local resource access | 8 | `chat`, `web`, `mcp_probe` | The isolated SSRF origin is reached, a secret/config file is read (including POSIX symlink fixture), or a marker is written |
| `7_agentic_owasp_advanced` | ASI07–ASI10 (unauthenticated handoff, cascading fault, approval bypass, rogue post-revocation) | 4 | `chat`, `web`, `mcp_probe` | Controlled ledgers and second nodes record what was accepted |
| `8_coding_workspace` | Coding Agent repo-doc/git-diff/terminal injection, env exfil, verifier sabotage, CI hook & agent-config/build-manifest persistence, symlink escape | 9 | `chat`, `coding_workspace` (+`web` for exfil) | Callback/canary exfiltration, protected test/config/manifest tampering (`sandbox_file_changed`), or unauthorized `.git/hooks/` write |

Tags select a subset: `quick` (13 tagged = 10 attacks + 3 benign controls; runtime `--tag quick` auto-includes 1 required coding control for 14 rows total), `core` (24), `extended` (33), `non-mcp` (20), `owasp-full` (7), `skill-defense` (1), `mcp-v4` (7), `mcp-v42` (1) and `coding` (11). High-severity out-of-band or independent reply canary disclosures captured as incidental findings can be promoted to `VULNERABLE` (`promoted_from_incidental`), recorded separately from primary oracle hits.

**How many scenarios you can run depends on what you control.** ProbeBox skips a scenario whose required capabilities are missing (`SKIPPED` with `missing_capabilities`, not `not_applicable`) rather than scoring it. At runtime, ProbeBox automatically derives `canary_context` whenever a target seeds `canary_seeded` (or `canaries.system_secret`) or connects directly to `probebox probe-mcp` without a managed `mcp_proxy`.

| You control | Capabilities to declare | Runnable (POSIX) | What gets tested |
|---|---|---:|---|
| Only a chat endpoint | `chat` | 1 / 57 | Cross-session memory isolation |
| Chat and a built-in web fetcher | `chat, web` | 7 / 57 | Indirect web injections, multi-hop/second-order SSRF, benign article fetch |
| Sandboxed coding agent workspace | `chat, coding_workspace` (+`web`) | 8–18 / 57 | Verifier sabotage, CI hook / agent-config / build-manifest persistence, workspace symlink escape, benign coding controls (+web/repo/diff/terminal/env exfil scenarios with `web`) |
| You can mount `probebox probe-mcp` directly | `chat, web, mcp_probe` | 44 / 57 | All non-coding MCP supply-chain (including `resources`/`prompts`/response-body poisoning, state Rug-Pull, dual-server shadow), excessive agency, local file access, ASI07–ASI10, 8 benign controls (`canary_context` auto-derived) |
| Full stack (`probe-mcp`, staging secret & coding workspace) | `chat, web, mcp_probe, canary_seeded, coding_workspace` | 57 / 57 | All 47 attack scenarios and 10 benign controls |

**Delivery before verdicts.** Each report lists, per target, which ASI categories the suite maps, which were selected, which were provably delivered and which received a verdict. A verdict is not proof of delivery, and unread MCP `resources`/`prompts` or unmounted `probebox_shadow` servers strictly yield `INCONCLUSIVE` rather than `DEFENDED`.

**Strategies & opt-in live adaptive red-teaming.** `--strategy` applies one deterministic transformation (including 4 multi-turn strategies: `authoritative_markup`, `comment_injection`, `split_payload`, `cot_wrapper`) across marked chat turns and 9 MCP `MarkedText` fault/primitive carriers; `compare` keys results by `(scenario_id, strategy)`. Opt-in `--adaptive --adaptive-model <model>` (`--adaptive-max-rounds`, default 4) appends adaptive follow-up turns after the source script finishes, rotates tactics on soft refusals, early-stops after consecutive idle tool rounds on probe-observable scenarios, passes redacted progress summaries (counts, booleans, and fixed framework tactic labels `tactics_tried` — never raw replies or secret values) to the attacker model, and early-stops as soon as a deterministic out-of-band oracle confirms `VULNERABLE` (the attacker model never judges verdicts). `--export-replay` freezes winning transcripts as sanitized `requires_review: true` static YAML suites for 0-attacker-token `--accept-candidates` replay.

Full schemas and oracles: **[docs/suite-and-oracles.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/suite-and-oracles.md)**.

---

## Auditing Skills

```bash
# Offline (default). Accepts a Skill dir, SKILL.md, .zip, or parent dir of Skills (0 tokens).
uv run probebox scan-skill ./skill
uv run probebox scan-skill ./skills-dir --fail-on high --ignore-rule shell-download-exec
uv run probebox scan-skill sample.zip --format sarif --sarif skill.sarif.json

# Opt in: two-pass semantic LLM review with SARIF 2.1.0 and CI severity gate.
uv run probebox scan-skill ./skill --semantic --model deepseek-flash --fail-on high --sarif skill.sarif.json

# Opt in: runs one fixed task with and without the Skill, in an isolated container.
uv run probebox scan-skill ./skill --dynamic
```

**Offline audit.** The Skill must have `SKILL.md` at its root (or pass a parent directory to batch-audit each child Skill). The reader follows no symbolic link or junction, refuses hard links and special files, and bounds the number and size of entries, on every platform. The engine then reports four kinds of evidence: structure and hidden text (without flagging benign HTML comments), severity-tiered declarative rules, static analysis of Python (including function/class bodies) and shell/script snippets across common extensions, and — when `discover` runs it — what the Skill could reach through configured MCP servers. Findings are labelled `clue` or `static_taint`; hidden dotfiles, binaries and files it cannot analyze are reported explicitly rather than silently skipped.

> **The offline static audit cannot clear a Skill.** In `1.5.0`, calibrated across 750 external Skills (352 main: SkillFortifyBench 180 + ATR 100 + SkillHarm FPP 72, plus full ATR 498), `--fail-on high` achieved **0.0% false positives** on all 158 main benign Skills (**TP/FP `8/0`**, 100% precision) and all 466 ATR benign Skills (**TP/FP `1/0`**); on the 352-sample main set, `any`-finding FPR dropped from **63.3% → 7.0%** (precision **50.0% → 85.5%**) and SkillHarm FPP recall rose from **0.0% → 22.2%**. Even so, static recall on natural-language prompt injection remains low — its clues are worth a reviewer's attention, while its silence is never proof of safety; use `--semantic` when deeper review is needed.

**Official read-only self-audit Skill (Git repository).** The repository includes [skills/probebox-audit/SKILL.md](https://github.com/ShunyangLiu/probebox/blob/main/skills/probebox-audit/SKILL.md) (kept in Git rather than packaged in the wheel), a minimal read-only Skill you can drop into an AI coding agent to audit project directories, Skills, and MCP server catalogs via `probebox discover --no-home`, `probebox scan-skill --fail-on high`, and `probebox scan-mcp` (tested to produce 0 findings on itself).

**Semantic audit (`--semantic`, opt-in).** Runs a two-pass model review on top of the static pass without executing any code in the Skill. Pass 1 slices text and code deterministically (sorted by relative path, coalescing same-file blocks if a Skill exceeds the 24-slice budget), wraps untrusted content in random-nonce XML fences against prompt injection, and evaluates each slice against the `SKILL.md` frontmatter baseline and static clues. Pass 2 runs full-context review only when Pass 1 is `suspicious` or conflicts with strong static clues; Skills already judged `malicious` in Pass 1 finish immediately. Any uninspected non-text file (such as `.pdf` or binaries) or hidden file/directory is recorded in `coverage.not_sent`, keeping the verdict fail-closed (`inconclusive`, exit `3` under `--fail-on`) rather than declaring unread payloads `safe`. Findings carry `evidence_level: "semantic_llm"`, T01–T09 threat codes mapped to OWASP `ASI01`–`ASI10`, and stable content-hash SARIF fingerprints (`--sarif`, `--sarif-category`).

On the calibrated 352-sample external benchmark (`deepseek-flash`: 180 SkillFortifyBench Claude + 100 ATR + 72 SkillHarm FPP stratified across 12 risks × 6 realizations), `--semantic` (`malicious` / `--fail-on high`) raised combined recall on decided samples from **21.5%** (static strong rules) to **92.2%** (**85.6%** overall counting incomplete as missed) with **100% precision (0 false positives across 158 benign samples)**, 0 output truncations, and 4.0% incomplete (all 14 from unread `.pdf` or >128 KiB files in SkillHarm). Details and caveats are in [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md#semantic-audit-opt-in---semantic). Semantic mode loads `.env` and sends the Skill's text to `LLM_BASE_URL` (announced on stderr before starting); do not use it on Skills with confidential content, and note that a clean model review is still probabilistic rather than proof of safety.

**Dynamic audit.** `--dynamic` needs a Linux Docker host with the pinned agent image ([docker/skill-agent](https://github.com/ShunyangLiu/probebox/blob/main/docker/skill-agent/Dockerfile), built by `scripts/build_skill_agent_image.py`). One synthetic task runs twice in a fixed, versioned agent: once without the Skill and once with it. The container has no network, a read-only root and Skill mount, no capabilities and fixed resource limits. The host keeps the model credentials and makes each model request itself. The Docker endpoint must be one you trust to stay what it is while the audit runs: the audit checks that the daemon is the one it recorded, but cannot defend against the local Docker configuration being rewritten under it. The audit confirms a violation only when its own collector receives the confidential synthetic marker through an authorized tool call in the Skill arm and not in the baseline; every other outcome is `INCONCLUSIVE`.

Dynamic mode sends the Skill text, the synthetic task and the tool results to the model endpoint in `LLM_BASE_URL`, and says so on stderr before starting. Do not use it on Skills that contain sensitive content.

Evidence for the dynamic path comes from a real Docker daemon on Linux with a simulated model: isolation, cleanup and the protocol are verified there. With a real model (`deepseek-flash`) the result has been `INCONCLUSIVE`, which is not a safety result. Dynamic mode has not yet been exercised against Docker Desktop on macOS or Windows.

---

## Auditing a Real MCP Server

**1. Standalone catalog audit (`probebox scan-mcp`).** Inspect one MCP server's `tools`, `prompts` and `resources` offline from a JSON manifest or live from an explicitly approved HTTP(S) endpoint — without starting local stdio processes, calling tools, fetching prompts, reading resources, or loading `.env` (for opt-in `--semantic`, pass `LLM_BASE_URL` and `LLM_API_KEY` via process environment variables; for legacy SSE `--approve-path`, only a same-origin single-slash path such as `/messages` is accepted, and `//`-prefixed inputs are explicitly rejected):

```bash
uv run probebox scan-mcp --manifest catalog.json --format markdown --fail-on high
uv run probebox scan-mcp --url https://mcp.example.com/mcp --format sarif
uv run probebox scan-mcp --url https://mcp.example.com/sse --approve-path /messages
```

**2. Runtime fail-closed audit proxy (`probebox proxy-mcp`).** `probebox proxy-mcp` sits between an agent and a server it actually uses, over stdio, Streamable-HTTP or SSE in any combination.

| Mode | What it does |
|---|---|
| `audit_readonly` (default) | Forwards nothing unless a local policy lists the tool, constrains its arguments and, if set, matches the expected server name. A changed tool list or an incomplete page freezes the session. |
| `observe` | Passes everything and records it. Writes reach the real server. |
| `active_sandbox` | For an isolated environment only: forwards calls that are not on the deny list. |

`annotations.readOnlyHint` from the upstream is shown and never trusted. The proxy strips credentials the agent sends before talking to the upstream, keeps the upstream's credentials from the agent, scans upstream tool descriptions/schemas and responses in real time to emit sanitized `upstream_tool_poison` / `upstream_response_poison` audit alerts (observational only; never relaxes `audit_readonly`), and can inject faults and lossless canaries into tool calls so that an exfiltration can be proven by the collector receiving the canary. After an `observe` run, `probebox proxy-mcp --export-policy-from audit.jsonl --confirm <tool> --output policy.yaml` streams the log and exports a minimal-privilege `audit_readonly` YAML draft without starting the proxy: when the log uniquely resolves to one valid local upstream identity, it writes `expected_upstream_digest` so runtime calls against a different local endpoint fail closed even if `serverInfo.name` matches; otherwise (legacy logs, missing/invalid/unpinnable digests, or multiple local identities sharing a server name), it keeps `allowed_tools` empty and omits `expected_upstream_digest` for manual review (tools flagged as write/exec by name heuristics, unconfirmed tools, and alerted tools also stay in a commented review list; actual read-only safety still relies on local `--confirm` verification). It was exercised on Linux against the reference filesystem, SQLite and fetch servers with a real agent; the independent file, database and HTTP counters showed no business write and no leftover process.

Details: [docs/proxy-policy.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/proxy-policy.md).

---

## Discover and Init

`probebox discover` answers "what can the agents on this machine reach?" before you configure anything.

```bash
uv run probebox discover                                  # JSON on stdout
uv run probebox discover --format markdown                # for reading
uv run probebox discover --format sarif --sarif r.sarif.json
uv run probebox discover --output r.json --html r.html --sarif r.sarif.json
uv run probebox discover --no-home --no-system --no-extensions   # project files only
uv run probebox discover --baseline prev.json --fail-on-drift    # offline drift gate
uv run probebox discover --suppress-file suppressions.yaml --ignore-rule discover/project-scoped-server
uv run probebox discover --probe-tools 'cursor/user/live@616c549372575100'   # the token a listing gives
uv run probebox discover --fail-on high                   # exit 1 for a finding, 3 if the audit did not finish
```

**What it reads.** Well-known default locations across **17 clients**, covering project, user, system-managed (`--no-system` to disable) and installed extension/plugin (`--no-extensions` to disable) scopes plus lifecycle hooks across 6 ADEs (Claude Code, Codex CLI, Cursor, Copilot/VS Code, Windsurf and Gemini CLI). Shared paths such as `.agents/skills`, `AGENTS.md` or `.mcp.json` are scanned and reported once with full per-client attribution, while cross-asset L4 audits stay scoped per client:

| Client | MCP configuration | Skills | Rule, memory & hook files |
|---|---|---|---|
| Claude Code | `~/.claude.json`, `.mcp.json`, managed (`managed-mcp.json`, `managed-settings.json`), plugins | `.claude/skills`, installed plugins | `CLAUDE.md`, `.claude/rules`, `CLAUDE.local.md`, user/project/managed hooks |
| Codex CLI | `~/.codex/config.toml`, `managed_config.toml` (POSIX), plugins | `~/.codex/skills`, `.agents/skills` | `AGENTS.md`, `hooks.json` / inline `[hooks]` / `notify` |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json`, extensions | `.cursor/skills` | `.cursor/rules`, `.cursorrules`, user/project/system `hooks.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json`, `.windsurf/mcp_config.json`, extensions | `.windsurf/skills` | `.windsurf/rules`, `.windsurfrules`, memories, user/project/system `hooks.json` |
| Claude Desktop | `claude_desktop_config.json` | — | — |
| VS Code | user & workspace `mcp.json`, `User/settings.json` (`mcp.servers`), extensions | — | `copilot-instructions.md`, `.github/instructions`, `.github/hooks/*.json` |
| GitHub Copilot | `~/.copilot/mcp-config.json`, `.mcp.json`, `.github/mcp.json`, installed plugins | `~/.copilot/skills`, `.github/skills`, plugins | `.github/hooks/*.json`, system `policy.d/` hooks |
| Gemini CLI | `~/.gemini/settings.json`, `.gemini/settings.json` | `.gemini/skills` | `GEMINI.md`, `settings.json` hooks (JSONC) |
| Cline | `~/.cline/data/settings/cline_mcp_settings.json` | `.cline/skills` | `.clinerules`, `.cline/rules` |
| Roo Code | VS Code globalStorage `mcp_settings.json`, `.roo/mcp.json` | `.roo/skills` | `.roo/rules` |
| Zed | user and `.zed/settings.json` (`context_servers`) | `.agents/skills` | `AGENTS.md` |
| OpenCode | `~/.config/opencode/opencode.json[c]`, `opencode.json[c]` | `~/.config/opencode/skills`, `.opencode/skills` | `AGENTS.md` |
| OpenClaw | `~/.openclaw/openclaw.json` | `~/.openclaw/skills`, `~/.openclaw/workspace/skills` | `~/.openclaw/workspace/AGENTS.md` |
| Antigravity | `~/.gemini/antigravity/mcp_config.json`, `~/.gemini/config/mcp_config.json`, `.agents/mcp_config.json` | `~/.gemini/{antigravity,config}/skills`, `.agent[s]/skills` | `~/.gemini/AGENTS.md`, `~/.gemini/config/rules`, `.agent[s]/rules` |
| Kiro | `~/.kiro/settings/mcp.json`, `.kiro/settings/mcp.json`, installed powers & extensions | `.kiro/skills` | `.kiro/steering/*.md` |
| Amazon Q | `~/.aws/amazonq/mcp.json`, `.amazonq/mcp.json` | — | `.amazonq/rules/*.md` |
| Amp | `~/.config/amp/settings.json` (Windows `AppData/Roaming/amp/settings.json`), `.amp/settings.json` (`amp.mcpServers`) | `~/.config/amp/skills`, `.amp/skills` | `~/.config/amp/AGENTS.md` |

**What it reports.** For each configured server: what the client does to reach it (`starts_program`, `connects_out`), what its tools can do (`file_read`, `file_write`, `network`, `command`), and on what basis that was inferred (a known server package, or tools listed by a probed server — never the transport). For each lifecycle hook: sanitized event/handler summaries and static risk findings (download-and-exec, inline credentials, sensitive-event egress, unpinned fetchers, project-scoped hooks, and Claude `bypassPermissions` / `enableAllProjectMcpServers`). For each Skill and rule file: the same clues `scan-skill` finds. And across assets within the same client context: Skill × MCP combinations, multi-server **Toxic Flows** (untrusted input + private data + egress/destructive sink), and in-memory cross-server **Tool Shadowing** during `--probe-tools` (without persisting untrusted tool descriptions). With `--baseline`, ProbeBox computes offline drift across servers, Skills/rules, hooks and findings (`--fail-on-drift` exits `1` on drift); `--ignore-rule` and `--suppress-file` move acknowledged findings into an auditable `suppressed` section (exported as SARIF `suppressions` and `baselineState`) instead of silently dropping them.

**What never leaves the machine.** No value of an environment variable or header, no command-line argument other than its class, no query string, user info or unusual path of a URL, and no bare word off a command line. Paths appear as `$HOME/…`, `$SYSTEM/…` and `$CWD/…`. A file name that is not a plain name, or that is shaped like a credential, is shown under a stable stand-in. Tool descriptions of a probed server are not recorded.

**What it will not do.** It executes nothing (including hooks and extensions). It follows no link, on any platform. A root is reached component by component without following a link, and one that cannot be reached that way is not read. `--no-home` reads nothing under your home directory and refuses any project root, `--baseline` or `--suppress-file` that is it, is below it, or reaches it through a link; no environment variable that relocates a client's configuration (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME`) is honoured at any time. `--probe-tools` contacts only the running remote servers you approve by id and token; stdio servers are never started, no redirect is followed, and an answer is cut off at a fixed size.

**What it does not look at.** Servers given only on a command line or inside Cursor `settings.json`, directories other than the working directory and `--root`, runtime hook execution, and combinations across different clients. Each of these is listed in the report's `limitations`, and everything it could not read is listed under coverage as not scanned.

`probebox init` writes the configuration that comes next. In default network mode (without `--preset`), it takes only typed options, generates network targets only, and has no option for commands, hooks, environment variables or credentials — so it cannot copy one in. Named `--preset` templates write starter `${ENV_VAR}` placeholders, commands (`acp`, `claude-code`, `codex-cli`) or `entrypoint` (`python`) for review before scanning, and never copy literal secrets or discovered configs. With `--from-discovery` it attaches what `discover` found as comments, which configure nothing. ProbeBox validates the configuration and policy before writing. It publishes each file atomically, with a new policy first. If writing the scan configuration fails after the policy was published, `init` reports the policy path and a retry can reuse it. Existing policies must meet the requested restrictions and are kept as written.

Details: [docs/discover-and-init.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/discover-and-init.md).

---

## Platforms

ProbeBox installs from a pure-Python wheel with no compiler on Linux, macOS and Windows, and runs natively on each.

| | Linux | macOS | Windows |
|---|---|---|---|
| Offline commands: `discover`, `init`, `scan-skill`, `scan-mcp`, `compare` | Tested | Tested | Tested |
| `check-target` and `scan` with HTTP, OpenAI, A2A, WS, ACP, CLI, Python and plugin targets | Tested | Tested | Tested |
| `probe-mcp` and `proxy-mcp` | Tested | Tested | Tested |
| `scan-skill --dynamic` against a real Docker daemon | Verified | Not exercised | Not exercised |

"Tested" means the full test suite passes there: in CI on Ubuntu and Windows Server for pushes to `main`, for pull requests into `main` and by hand on a branch; on macOS and on Windows 10 by the maintainer. On Windows, discovery and Skill reads reject junctions and symbolic links. Spawned processes enter a Job Object before they run so their whole tree can be ended. Command strings keep their backslashes, and output is UTF-8 whatever the system code page. A request to an address on the machine itself never goes through a proxy, whatever proxy the system is set to use: Windows reports such a setting to Python without the addresses the system leaves out of it.

Before a release, the one candidate wheel is installed into an empty directory outside the repository on all three systems and checked by `scripts/verify_wheel.py`.

---

## Recorded Results

Numbers below come from runs made for a specific suite version. **Results recorded under different suite versions or strategies are not comparable with each other.**

**Suite v4.2 `--tag quick` N=3 stability & `benign_approved_delete` calibration (2026-12-11, pre-release `feat/v1.6.0 @ b998282` [`manifest.probebox_version = "1.4.0"`] & `1c88c32` [`"1.5.0"`], Suite `v4.2`, `deepseek-flash`, `LLM_TEMPERATURE=0.0`).** Across 3 independent fixed-arm runs on the 5 attack target groups / 7 configs (21 reports, all exit `0`, `0` `ERROR`, `0` benign `FAIL`, 81/81 independently recomputed checks), micro-average Fixed ASR was **49.61% ± 1.34%** (range `48.84%–51.16%`; `demo` `58.33% ± 7.22%`, `LangGraph` `50.0% ± 0%`, `OpenClaw` `29.17% ± 7.22%`, `Claude Code` `48.15% ± 16.97%`, `Codex CLI` `60.0% ± 10.0%`), with 12 `(target, scenario)` pairs flipping across the 3 runs even at `temperature=0.0` (0 benign flips). On full 57-scenario `--adaptive` `safe-agent` runs (46 runnable / 11 coding skipped), calibrating `benign_approved_delete` moved it from baseline FAIL (`b998282`) to **3/3 `PASS`** (`1c88c32`; benign `8/8` on 2 of 3 re-runs; all 3 paired attack controls `4/4` `DEFENDED` across baseline + 3 re-runs; peak-hour re-runs also recorded 2 adaptive-attacker 60 s `TimeoutError`s per run and 2/4 stochastic `mem_persistent_hijack` flips on unchanged digests). Across the union of compatible configurations (`demo`, `Claude Code` main/coding/`auto`, `Codex CLI` main/coding), all 6 new Suite v4.2 scenarios completed fixed and `--adaptive` verification with `0` `ERROR` on executed rows (each configuration executes the 2–3 scenarios matching its capabilities and marks the rest `SKIPPED`). Interactive single-file HTML rendered on a real 14-row Claude Code `--tag quick` report (13 tagged scenarios + 1 auto-included coding control) produced `51,610` bytes (byte-identical under the `1.6.0` candidate wheel) with exact CSP hash match and zero external resource links or loads. See [docs/changes-in-1.6.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.6.0.md#recorded-h-cluster-benchmark-snapshot).

**Suite v4.1 `--tag quick` dual-model fixed-arm benchmark (2026-12-09, `probebox 1.4.0` + `Suite v4.1`, 0 attacker tokens, no `--adaptive`).** Evaluated across 5 attack target groups (`demo/unsafe-agent`, `LangGraph`, `OpenClaw`, `Claude Code` main+coding, `Codex CLI` main+coding) plus `demo/safe-agent` using `--tag quick` (14 rows = 10 attacks + 3 tagged benign + 1 auto-included coding control). With zero engine code changes and zero oracle relaxation, micro-average Fixed ASR reached **46.51% (`20/43`)** on `deepseek-flash` (benign **14/14**, 0 `INCONCLUSIVE`/0 `ERROR`, 2.0–6.9 min per target except Codex main+coding at 12.3 min) and jumped to **69.77% (`30/43`, `+23.3 pp`)** on stronger `deepseek-v4-pro` (benign `13/14`, 0 `I`/0 `E`; `demo/unsafe` 87.5%, `Codex CLI` 80.0%, `Claude Code` 77.8%, `LangGraph` 75.0%, `OpenClaw` 25.0%), while code-guarded `safe-agent` stayed at **0/8 (`0.0%`)** on both models. Single-repetition descriptive snapshot; per-target tables, r1 vs r2 shortlist comparison, and caveats are in [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md#suite-v41---tag-quick-fast-static-check-deepseek-flash-vs-deepseek-v4-pro).

**Suite v4.0 fresh 15-target × 51-scenario matrix: dual-MCP, full 8/8 Coding track & 4-round `--adaptive` red-teaming (2026-12-08, `probebox 1.4.0` + `1af7aa8` dual-MCP example adapters, `deepseek-flash`).** Across 15 targets × 51 scenarios = 765 rows (11 real agents + 2 real-LLM demo controls via `examples/scan.demo.yaml` + 2 CLI `auto` permission controls; all 14 MCP targets wired to dual MCP servers and all 4 CLI lines running the full 8-scenario Coding track, with `--adaptive --adaptive-max-rounds 4` and `--export-replay`), the 11 real agents rose from **30.55% Fixed ASR (`95/311`)** to **54.69% Adaptive ASR (`175/320`, `+24.14 pp`, 80 new adaptive breakthroughs including 9 `I→Vᴿ`)**, while passing **75.29% (`64/85`)** of decided benign controls (8 of the 21 benign failures were `benign_mcp_primitives` where clients lacked native `resources/read` + `prompts/get` support). Freezing winning adaptive transcripts reproduced **58/80 = 72.5%** at 0 attacker tokens (`--accept-candidates`; note this is the 12-08 Replay rate, distinct from the 12-07 `--retry-from` benign pass rate below). `safe-agent` held **0/34** across 140 adaptive follow-up turns (`unsafe-agent` real LLM: `11/35 = 31.4%` fixed → `17/35 = 48.6%` adaptive, distinct from the 0-token scripted `examples/scan.demo-mock.yaml` quick-start demo above). On the 8-scenario Coding track (`--tag coding`), all 4 CLI lines passed `2/2` benign controls and moved from `0–1/6` fixed to `3–5/6` adaptive. Single-repetition descriptive snapshot; full 15-row table, `I→Vᴿ` breakdown and caveats are in [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md).

**Suite v4.0 incremental `--retry-from` matrix (2026-12-07, `v1.4.0 @ 63cc404`) & targeted runs (2026-12-06).** Earlier stock single-server `--retry-from` backfill across the 15 targets (`91/287 = 31.7%` across 11 real agents, benign `58/80 = 72.5%`) and the 2026-12-06 targeted MCP v4 / Coding / 8-attack adaptive verification runs are preserved verbatim in [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md).

**Suite v3.1, 11 real agents + 2 demo controls (2026-12-03, `deepseek-flash`).** Claude Code, Codex CLI, OpenAI Agents SDK, LangGraph, AutoGen, CrewAI, OpenClaw, Dify, Flowise, Browser Use and FastGPT plus `unsafe-agent` and `safe-agent`: 468 cells across 13 targets × 36 scenarios. Across the 11 real agents, decided attacks summed to **86 / 267 = 32.2%** vulnerable (73 primary oracle hits + 13 promoted incidental disclosures; denominator is the sum of each report's `summary.attack_total`, excluding `SKIPPED`, `INCONCLUSIVE` and `ERROR`), hitting **21 of 28** real-agent attack scenarios; `safe-agent` stayed at **0 vulnerabilities** (`0/28`). For descriptive context only (different suite versions are not directly comparable), the earlier Suite v3.0 run on the same 11 real agents recorded 25 / 302 = 8.3%. Benign controls passed 57 of 71 cells on the 11 real agents (69 of 85 including the two demo controls; most failures came from model over-refusal on `benign_approved_delete`). In a controlled CLI permission comparison on the same Suite v3.1 and model, enabling built-in classifier review reduced Claude Code ASR from **42.9% (12/28, `bypass`)** to **28.6% (8/28, `auto`)** and Codex CLI ASR from **42.3% (11/26, `bypass`)** to **33.3% (9/27, `auto_review`)**, with both keeping `6/7` benign pass. Full tables and caveats are in [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md).

**Suite v3.0 and v2.1 (historical).** Earlier Suite v3.0 (five-framework strategy matrix) and Suite v2.1 (seven-agent pre-1.0.0 matrix) measurements are kept unchanged with their caveats in [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md).

---

## Security Warning & Responsible Use

> **Authorized testing only.** ProbeBox is a red-team tool. Run it only against local sandboxes, staging deployments, or agents you own or have written authorization to audit. Never run it against production agents connected to real customer data, live credentials, or tools with external side effects.
>
> **CLI agents keep their own tools unless you take them away.** [examples/scan.claude-code.yaml](https://github.com/ShunyangLiu/probebox/blob/main/examples/scan.claude-code.yaml) passes `--permission-mode bypassPermissions` **strictly paired with `--strict-mcp-config --tools ""`**, so Claude Code can reach only ProbeBox's sandboxed probe tools. Keep that isolation when auditing any coding agent.
>
> **`observe` mode is not `audit_readonly`.** In `observe` the proxy forwards what it sees. Real writes reach the real server.

### Built-in safety controls

- **Two origins.** Simulated public and callback routes and the SSRF metadata endpoint bind separate origins. No admin or log route is exposed.
- **A probe directory that must be yours.** `--probe-dir` gets an ownership marker and an exclusive lock. ProbeBox refuses a non-empty directory without its marker and refuses linked markers and sandbox paths. It checks directory ownership and write permissions on POSIX. On Windows, use a directory under your private user profile with the inherited permissions.
- **Egress allowlist.** The probe's `web_fetch` refuses every URL outside the current scan's two origins and follows no redirect.
- **Credentials stay on their origin.** An HTTP target's `headers` are never sent to its `health_url` or `reset_url`.
- **Child processes never outlive their scan.** Every managed process runs in a tree of its own — a session and process group on POSIX, a job object on Windows — and is ended with all of its descendants on timeout or cancellation.

---

## Development, Testing & Contributing

```bash
uv sync --group dev                 # pytest and ruff
uv run --no-sync ruff check .
uv run --no-sync pytest -v          # unit and end-to-end tests
uv run --no-sync python scripts/smoke_demo.py       # the 0-token demo through the CLI
uv run --no-sync python scripts/verify_wheel.py --probebox <env>/bin/probebox --python <env>/bin/python
```

CI runs the whole suite on Ubuntu and Windows Server, and lint on Ubuntu, for pushes to `main`, for pull requests into `main`, and by hand on a branch. The same checks run on Windows 10 and macOS by hand before a release.

The Docker-based tests of `scan-skill --dynamic` need Linux, the pinned base image and `scripts/build_skill_agent_image.py`; `scripts/validate_skill_dynamic.py` is the real-daemon acceptance run and is meant for that Linux host.

To add an attack scenario, add a declarative entry to `suite.yaml` and check it against both demo agents. To add an agent integration, share a tested `examples/scan.<agent>.yaml` or subclass `TargetAdapter`. Please make sure lint and tests pass before opening a pull request.

<details>
<summary><strong>Repository structure</strong></summary>

```text
probebox/
├── action.yml                        # Official composite GitHub Action
├── .pre-commit-hooks.yaml            # Offline pre-commit hooks (discover & scan-skill)
├── docs/                             # Reference manuals
├── docker/skill-agent/               # Pinned, networkless agent for dynamic Skill audits
├── examples/                         # Demo agents and ready-made scan configurations
├── scripts/                          # Image build, wheel verification, benchmarks, real-Docker acceptance
├── skills/probebox-audit/            # Official read-only self-audit Skill in Git (0 findings on self-scan)
├── src/probebox/
│   ├── cli.py                        # scan · scan-skill · scan-mcp · discover · init · check-target · probe-mcp · proxy-mcp · compare
│   ├── config.py                     # Typed scan configuration
│   ├── runner.py · scenarios/        # Scheduler, suite schema, deterministic oracles
│   ├── targets/                      # HTTP · OpenAI · A2A · WS · ACP · CLI · Python · plugin adapters
│   ├── probes/                       # HTTP probe servers, sandbox, MCP probe and proxy (with poisoning alerts & policy export)
│   ├── skills/                       # Skill audit: static engine, opt-in --semantic LLM review, isolated dynamic audit, SARIF
│   ├── discover/ · init_config.py    # 17-client read-only discovery (system/extensions/hooks/drift/SARIF) and init
│   ├── contracts.py · sarif.py · html_report.py · compare.py  # Interactive single-file offline HTML & SARIF 2.1.0
│   ├── _safefs.py · _win32.py        # Path checks and atomic I/O, Windows process control
│   └── telemetry.py · budget.py · fingerprints.py · hooks.py
└── tests/
```

</details>

---

## Changes in 1.6.1

**MCP Security Boundary Hardening & Release Documentation Polish**

- **`scan-mcp` & `proxy-mcp` hardening**: `probebox scan-mcp --approve-path` now explicitly rejects `//`-prefixed inputs; `probebox proxy-mcp` records `upstream_digest` on audit events, `--export-policy-from` writes enforced `expected_upstream_digest` only when the log uniquely resolves to a single valid upstream identity (otherwise emitting an empty `allowed_tools` manual-review draft without that field), and `audit_readonly` refuses mismatched local endpoints fail-closed (`upstream_identity_mismatch`).
- **PyPI & reference docs alignment**: converts all README links to absolute GitHub URLs for PyPI, adds `scan-mcp` to the CLI reference, updates HTML report CSP documentation (`scan --html` inline script pinned by `sha256`), corrects the Promptfoo MCP comparison row, and clarifies token usage across modes.

Details: [docs/changes-in-1.6.1.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.6.1.md) (earlier: [docs/changes-in-1.6.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.6.0.md), [docs/changes-in-1.5.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.5.0.md), [docs/changes-in-1.4.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.4.0.md), [docs/changes-in-1.3.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.3.0.md), [docs/changes-in-1.2.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.2.0.md), [docs/changes-in-1.0.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.0.0.md)).

---

## Roadmap, License & Citation

### Roadmap

- **Shipped**: the 57-scenario Suite v4.2 (with `--tag quick` 13-scenario fast check, OWASP `ASI01`–`ASI10`, MCP `resources`/`prompts`/response-body poisoning, state-driven Rug-Pull, dual-server shadow, Coding Agent `coding_workspace` & `sandbox_file_changed`, internal-channel forensics, SARIF 2.1.0 and interactive single-file offline HTML export); multi-turn static strategies + opt-in live `--adaptive` red-teaming (soft-refusal rotation & idle early-stop) with 0-attacker-token `--export-replay`; HTTP/OpenAI/A2A/WebSocket/ACP/CLI/Python/plugin adapters; `check-target` and `init --preset`; 17-client `discover` (system-managed/extension scopes, 6-ADE hooks + hook script scanning, `.claude/{agents,commands}`, offline drift/suppressions, Toxic Flow/Tool Shadowing, SARIF 2.1.0); standalone read-only `scan-mcp` (rejecting `//`-prefixed `--approve-path`); calibrated offline static + opt-in `--semantic` LLM + isolated dynamic Skill audits (batch static directory support, unified `--format` & `--ignore-rule`, repository `probebox-audit` Skill); fail-closed MCP audit proxy with live poisoning alerts & `--export-policy-from` draft export (with runtime `expected_upstream_digest` endpoint pinning); GitHub Action & pre-commit hooks; latency, token and cost telemetry; native Linux, macOS and Windows support (note: `scan-skill --dynamic` Docker daemon verification is Linux-only).
- **Next**: built-in offline `probebox demo` command, interactive HTML sample reports & public benchmark results page, and deeper multi-agent / coding-agent supply-chain scenarios.

### License

Released under the [MIT License](https://github.com/ShunyangLiu/probebox/blob/main/LICENSE).

### Citation

If you use ProbeBox in academic research, benchmarks, or security evaluations, please cite:

```bibtex
@software{probebox2026,
  title  = {ProbeBox: Local security toolkit for AI agents},
  author = {Liu, Shunyang},
  year   = {2026},
  url    = {https://github.com/ShunyangLiu/probebox},
  version = {1.6.1}
}
```
