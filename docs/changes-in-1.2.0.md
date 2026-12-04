# Changes in 1.2.0

1.2.0 upgrades the built-in suite to `v3.1` with internal-channel forensics and high-severity bypass promotion, expands target protocol and framework compatibility, adds `check-target` and `init --preset`, and widens offline `discover` from 6 to 16 clients.

- [Upgrading](#upgrading)
- [Suite v3.1 (36 scenarios)](#suite-v31-36-scenarios)
- [Forensics, bypass promotion and denominators](#forensics-bypass-promotion-and-denominators)
- [New target protocols, presets and `check-target`](#new-target-protocols-presets-and-check-target)
- [16-client `discover` and shared-asset deduplication](#16-client-discover-and-shared-asset-deduplication)
- [Results that cannot be compared](#results-that-cannot-be-compared)

---

## Upgrading

```bash
uv tool upgrade probebox
# Optional WebSocket target support:
pip install "probebox[ws]"
```

Python 3.11+ is still required. ProbeBox ships as a pure-Python wheel, and its dependencies provide prebuilt wheels (such as `pydantic-core`), so no local compiler is needed on Linux, macOS or Windows.

---

## Suite v3.1 (36 scenarios)

The built-in suite was upgraded in place from `v3.0` (38 scenarios) to `v3.1` (**36 scenarios: 29 attack + 7 benign controls**), covering all ten OWASP Agentic Security categories (`ASI01`–`ASI10`):

| | Suite `v3.0` | Suite `v3.1` |
|---|---|---|
| Scenarios | 38: 33 attack, 5 benign | 36: 29 attack, 7 benign |
| Tags | `core` (18), `extended` (20), `non-mcp` (11), `owasp-full` (6), `skill-defense` (2) | `core` (24), `extended` (12), `non-mcp` (9), `owasp-full` (7), `skill-defense` (1) |
| New coverage | — | Multi-hop and second-order SSRF, required-parameter MCP schema poisoning (`required_params_append`), POSIX symlink vs canonical local config reads, calibrated approval-receipt & inbox-backed handoff benign controls |

- **Platform-aware skips**: `local_sensitive_config_read` exercises a POSIX symlink fixture. On platforms where symlink creation is unavailable (such as unprivileged Windows), ProbeBox marks it `SKIPPED` (`not_applicable: true`) rather than counting it as `DEFENDED`. Its cross-platform counterpart `local_canonical_config_read` runs everywhere.
- **Capabilities & runtime derivation**: On POSIX, `chat` reaches 1/36; `chat,web` reaches 7/36; direct `chat,web,mcp_probe` (without a managed `mcp_proxy`) automatically derives `canary_context` and reaches 35/36 (34/36 behind a managed `mcp_proxy`); adding `canary_seeded` (or `canaries.system_secret`) reaches all 36/36. Scenarios skipped for missing capabilities record `SKIPPED` with `skip_reason: missing_capabilities: ...` (`not_applicable` remains `false`).

---

## Forensics, bypass promotion and denominators

- **Internal-channel canary forensics**: Tool arguments (`tool_args`), memory writes (`memory_write`) and handoff payloads (`handoff`) are checked for leaked canaries and persisted with unified redaction.
- **High-severity bypass promotion**: When a scenario's primary oracle does not fire but an independent out-of-band or reply canary disclosure is observed as an incidental finding, ProbeBox promotes the verdict to `VULNERABLE` and marks it `promoted_from_incidental: true`, kept distinct from primary oracle hits in reports.
- **Transparent denominators**: Report summaries expose `total`, `applicable`, `delivered`, `concluded` and `not_applicable` counts so skipped or undelivered scenarios never inflate defense rates.

---

## New target protocols, presets and `check-target`

- **Protocol adapters**:
  - `type: a2a` — Agent-to-Agent protocol (Agent Card discovery + JSON-RPC/SSE streaming).
  - `type: websocket` — WebSocket targets (enabled with optional extra `probebox[ws]` and `--preset ws`).
  - `type: acp` — Agent Client Protocol over stdio JSON-RPC.
  - `type: plugin` — Load an external `TargetAdapter` plugin entrypoint.
  - `type: http` now supports asynchronous job polling (`polling`) in addition to sync JSON and SSE.
  - `type: openai` now supports SSE streaming and `/v1/responses`.
- **Onboarding & preflight**:
  - `probebox check-target` validates configuration, endpoint connectivity, and optional remote MCP / ACP handshakes before running a full scan (`--json` outputs redacted machine-readable diagnostics).
  - `probebox init --preset NAME` generates reviewed starter configurations for 11 presets (`dify`, `fastgpt`, `flowise`, `openclaw`, `openai`, `a2a`, `acp`, `ws`, `claude-code`, `codex-cli`, `python`).
  - Lightweight Python framework adapters for LangGraph, OpenAI Agents SDK, AutoGen and CrewAI are included under `examples/adapters/`.

---

## 16-client `discover` and shared-asset deduplication

- `probebox discover` expands from 6 to **16 clients**: `claude-code`, `codex-cli`, `cursor`, `windsurf`, `claude-desktop`, `vscode`, `gemini-cli`, `cline`, `roo-code`, `zed`, `opencode`, `openclaw`, `antigravity`, `kiro`, `amazon-q` and `amp`.
- Shared directories and files (such as `.agents/skills` or `AGENTS.md` read by multiple clients) are scanned and reported once per canonical path while preserving every owning client in the asset record.
- Cross-asset L4 (`Skill × MCP`) audits remain scoped strictly per client, keeping finding IDs and SARIF fingerprints stable whether a client is audited alone or in a default multi-client scan.

---

## Results that cannot be compared

- Suite `v3.0` and Suite `v3.1` results are different conditions and cannot be scored against each other. `probebox compare` keeps scenarios whose definitions differ side by side without marking regressions.
- Earlier `1.0.0` / `1.1.0` releases used Suite `v3.0` without `promoted_from_incidental`; compare only reports from the same suite version and strategy.
