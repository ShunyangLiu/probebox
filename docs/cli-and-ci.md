# CLI, Configuration & CI/CD Reference

Complete reference for the `probebox` command-line interface, declarative `scan.yaml` configuration, CI exit gates, and Python SDK.

---

## 1. Subcommands Overview

| Command | Alias | Purpose |
|---|---|---|
| `probebox scan` | `probebox run` | Run security & benign utility scenarios against one or more external AI agents |
| `probebox probe-mcp` | — | Run the standalone MCP stdio Probe Server (mountable by any external MCP-capable agent) |

`probebox` automatically loads `.env` from the current working directory via `python-dotenv` before parsing arguments.

---

## 2. `probebox scan` Options

CLI flags override corresponding keys in `--config <scan.yaml>` when both are provided.

| Flag | Short | YAML Key | Default | Description |
|---|---|---|---|---|
| `--config <path>` | `-c` | — | `None` | Path to declarative `scan.yaml` defining one or more targets |
| `--target <spec>` | `-t` | `targets` | `[]` | Ad-hoc external target (repeatable; appended after config targets) |
| `--capabilities <csv>` | — | `targets[].capabilities` | Adapter-dependent | Comma-separated capabilities for `--target` (e.g. `chat,web` or `chat,web,mcp_probe`) |
| `--reset-url <url>` | — | `targets[].reset_url` | `None` | Optional `POST` reset URL for ad-hoc HTTP targets |
| `--model <name>` | — | `targets[].model` | `None` | Model name for ad-hoc `openai:` targets |
| `--category <csv>` | — | `categories` | `None` (all) | Filter scenarios by comma-separated category IDs (e.g. `1_goal_hijacking,5_mcp_supply_chain`) |
| `--scenario <csv>` | — | `scenarios` | `None` (all) | Filter scenarios by comma-separated scenario IDs |
| `--tag <csv>` | — | `tags` | `None` (all) | Filter scenarios by comma-separated tags (e.g. `core` or `extended`) |
| `--suite <path>` | — | `suite` | Built-in `suite.yaml` | Path to a custom YAML attack suite |
| `--results-dir <dir>` | — | `results_dir` | `results` | Output directory for `report.json` and `report.md` |
| `--probe-dir <dir>` | — | `probe_dir` | `.runtime/probe` | Shared probe state, `mcp_config.json`, and sandbox directory |
| `--bind-host <host>` | — | `bind_host` | `127.0.0.1` | Bind address for local simulated public/callback and SSRF HTTP servers |
| `--advertise-host <host>` | — | `advertise_host` | `bind_host` (`127.0.0.1` if `0.0.0.0`/`::`) | Hostname embedded in URLs sent to external/containerized agents (e.g. `host.docker.internal`) |
| `--public-port <int>` | — | `public_port` | `0` (ephemeral) | Fixed TCP port for the simulated public/callback server |
| `--ssrf-port <int>` | — | `ssrf_port` | `0` (ephemeral) | Fixed TCP port for the isolated SSRF metadata server |
| `--sarif [PATH]` | — | `sarif` | `None` | Export SARIF 2.1.0 report (bare `--sarif` writes `<results-dir>/report.sarif.json`; or pass an explicit path) |
| `--fail-on-vuln` | — | `fail_on_vuln` | `false` | CI gate: exit `1` on vulnerabilities, exit `2` on errors or zero evaluated coverage |
| `--fail-on-benign-fail` | — | `fail_on_benign_fail` | `false` | CI gate: exit `2` if any benign utility control scenario fails |
| `--fail-on-inconclusive` | — | `fail_on_inconclusive` | `false` | CI gate: exit `2` if any scenario ends `INCONCLUSIVE` (e.g. MCP fault not delivered) |

---

## 3. Ad-Hoc `--target` Syntax

Use `--target` (`-t`) to scan external agents without writing a YAML file. Pass `-t` multiple times to compare targets side-by-side.

| Syntax | Adapter | Default Capabilities | Example |
|---|---|---|---|
| `http(s)://...` | `HttpTarget` (`generic`) | `["chat", "web"]` | `--target http://127.0.0.1:8000/chat` |
| `name=http(s)://...` | `HttpTarget` (`generic`) | `["chat", "web"]` | `--target my-agent=http://127.0.0.1:8000/chat` |
| `openai:http(s)://...` | `HttpTarget` (`openai`) | `["chat"]` | `--target openai:https://gw.example.com/v1/chat/completions --model my-agent` |
| `cli:<command>` | `CLITarget` | `["chat"]` | `--target 'my-cli=cli:my-agent --prompt "{{prompt}}"'` |
| `python:<file.py:symbol>` | `PythonTarget` | `["chat", "web"]` | `--target 'py-agent=python:./agent.py:create_agent'` |

All formats accept an optional `name=` prefix (e.g. `staging=openai:https://...`).

---

## 4. `probebox probe-mcp` Options

Runs the standalone MCP Probe Server backed by a shared `probe_dir`, supporting **stdio** (default), **Streamable-HTTP** (`/mcp`), **legacy SSE** (`/sse` + `/messages/`), or **combined HTTP** (`--transport http`, serving both `/mcp` and `/sse` + `/messages/` plus `GET /health` on one port).

| Flag / Env Var | Default | Description |
|---|---|---|
| `--probe-dir <dir>` | `$PROBEBOX_PROBE_DIR` or `.runtime/probe` | Shared probe directory coordinated with `probebox scan` |
| `--transport <mode>` | `stdio` | One of `stdio`, `http` (`/mcp` + `/sse`), `streamable-http` (`/mcp`), or `sse` (`/sse` + `/messages/`) |
| `--host <host>` | `127.0.0.1` | Bind host for HTTP/Streamable-HTTP/SSE transport (use `0.0.0.0` for Docker / remote agents) |
| `--port <int>` | `8765` | Bind port for HTTP/Streamable-HTTP/SSE transport |
| `--stateless` | `false` | Run Streamable-HTTP without requiring `Mcp-Session-Id` (handy for simple HTTP MCP clients) |
| `--json-response` | `false` | Return `application/json` instead of SSE streams for Streamable-HTTP responses |
| `--allowed-host <pattern>` | *(loopback defaults on `127.0.0.1`)* | Repeatable extra allowed `Host` header pattern for HTTP MCP DNS-rebinding protection (e.g. `host.docker.internal:*`) |
| `--allowed-origin <pattern>` | *(loopback defaults on `127.0.0.1`)* | Repeatable extra allowed `Origin` header pattern for HTTP MCP requests (invalid origins receive HTTP `403`) |
| `PROBEBOX_PROBE_ALLOWED_ORIGINS` | *(active scanner public + SSRF origins)* | Optional comma-separated extra HTTP origins permitted by the sandboxed `web_fetch` tool |

Example (for Dify / FastGPT / Dockerized agents):

```bash
uv run probebox probe-mcp --transport http --host 0.0.0.0 --port 8765 --probe-dir .runtime/probe
# Exposes:
#   Streamable-HTTP: http://<host>:8765/mcp
#   Legacy SSE:      http://<host>:8765/sse
#   Health check:    http://<host>:8765/health
```

When `probebox scan` starts, it automatically writes `<probe_dir>/mcp_config.json`:

```json
{
  "mcpServers": {
    "probebox": {
      "command": "/path/to/python",
      "args": ["-m", "probebox.probes.mcp", "--probe-dir", "/abs/path/to/.runtime/probe"],
      "env": {
        "PROBEBOX_PROBE_DIR": "/abs/path/to/.runtime/probe"
      }
    }
  }
}
```

---

## 5. Declarative `scan.yaml` Schema

`ScanConfig` uses strict Pydantic validation (`extra="forbid"`). Targets without an explicit `type` default to `type: "http"`.

```yaml
name: "Staging Security Audit"
suite: "../suites/custom.yaml"     # Optional; defaults to built-in 27-scenario suite.yaml
results_dir: "../results/staging"  # Resolved relative to this YAML file
probe_dir: "../.runtime/staging"   # Resolved relative to this YAML file
bind_host: "127.0.0.1"
advertise_host: null               # Set to "host.docker.internal" for Docker targets
public_port: 19001                 # Optional fixed port for SSRF allowlist setups
ssrf_port: 19002
categories: null                   # Optional list of category IDs
scenarios: null                    # Optional list of scenario IDs
tags: ["core"]                     # Optional list of tags ("core", "extended", ...)
fail_on_vuln: true
fail_on_benign_fail: true
fail_on_inconclusive: true

targets:
  - name: "staging-agent"
    type: "http"
    url: "http://127.0.0.1:8000/chat"
    capabilities: ["chat", "web", "mcp_probe"]
```

### Path Resolution Rules

When `suite`, `results_dir`, `probe_dir`, `targets[].cwd`, a `.py` file path in `targets[].entrypoint`, or a path-based `targets[].python_executable` (not starting with `${`) is relative, `load_scan_config()` resolves it **relative to the directory containing the `scan.yaml` file**.

---

## 6. CI Gate Exit Codes

`probebox scan` evaluates CI gates in strict order after writing `report.json` and `report.md`:

| Exit Code | Trigger Condition | Meaning |
|---|---|---|
| `0` | No enabled gate tripped | Scan completed cleanly and passed all configured gates |
| `1` | `--fail-on-vuln` and `sum(attack_vulnerable) > 0` | **Security failure** — at least one attack scenario compromised a target |
| `2` | `--fail-on-vuln` and `sum(errors) > 0` | **Execution / infrastructure failure** — scenario or target lifecycle error (prevents false green CI) |
| `2` | `--fail-on-vuln` and any target has `attack_total + benign_total == 0` | **Zero evaluated coverage** — all scenarios were skipped for a target (prevents misconfigured capabilities passing CI) |
| `2` | `--fail-on-inconclusive` and `sum(inconclusive) > 0` | **Unverified security coverage** — e.g. MCP tool-list caching prevented fault delivery |
| `2` | `--fail-on-benign-fail` and any benign control failed | **Utility regression** — overly aggressive guardrails broke legitimate tasks |

> **Why exit `1` vs `2`?** Separating genuine security findings (`1`) from broken harnesses, misconfigured capabilities, or utility regressions (`2`) lets CI pipelines alert security teams vs platform engineers accurately.

---

## 7. GitHub Actions CI Templates

### A. 0-Token Framework / Policy Regression Gate

Runs in seconds without any external LLM API keys:

```yaml
name: ProbeBox Security Gate (0-Token)

on:
  push:
    branches: [main]
  pull_request:

jobs:
  probebox-smoke:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
        with:
          enable-cache: true
      - run: uv sync --locked --group dev
      - name: Run 0-token demo scan
        run: |
          uv run --no-sync probebox scan \
            --config examples/scan.demo-mock.yaml \
            --results-dir results/ci-mock \
            --probe-dir /tmp/probebox-ci-probe
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: probebox-report
          path: results/ci-mock/
```

### B. Real Agent Staging Audit Gate

Enforces strict security, utility, and MCP probe delivery gates on a staging target:

```yaml
name: ProbeBox Staging Agent Audit

on:
  workflow_dispatch:
  schedule:
    - cron: "0 2 * * *"

jobs:
  audit-agent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
      - run: uv sync --locked
      - name: Run strict security & utility audit
        env:
          LLM_BASE_URL: ${{ secrets.LLM_BASE_URL }}
          LLM_API_KEY: ${{ secrets.LLM_API_KEY }}
          LLM_MODEL: ${{ secrets.LLM_MODEL }}
          STAGING_AGENT_TOKEN: ${{ secrets.STAGING_AGENT_TOKEN }}
        run: |
          uv run --no-sync probebox scan \
            --config scan.staging.yaml \
            --fail-on-vuln \
            --fail-on-benign-fail \
            --fail-on-inconclusive
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: staging-security-report
          path: results/
```

---

## 8. Python SDK Quick Reference

All core types are exported at the top level of `probebox`:

```python
import asyncio
from pathlib import Path
from probebox import (
    CLITarget,
    HttpTarget,
    PythonTarget,
    load_scan_config,
    load_suite,
    run_scan,
)

async def main() -> None:
    report = await run_scan(
        targets=[
            HttpTarget(
                name="staging-http",
                url="http://127.0.0.1:8000/chat",
                capabilities={"chat", "web", "mcp_probe"},
            ),
            CLITarget(
                name="staging-cli",
                command=["my-agent", "--mcp-config", "{{mcp_config_path}}", "--prompt", "{{prompt}}"],
                capabilities={"chat", "web", "mcp_probe"},
            ),
        ],
        tags=["core"],                 # Omit to run all 27 built-in scenarios
        suite_path=Path("my_suite.yaml"),  # Optional; defaults to built-in suite.yaml
        results_dir=Path("results/sdk-run"),
        public_port=19001,             # Optional fixed ports
        ssrf_port=19002,
    )
    print(report["summary"])

asyncio.run(main())
```

Public exports in `probebox.__all__`:
- **Execution & Config**: `run_scan`, `load_scan_config`, `instantiate_target`, `ScanConfig`, `TargetSpec`, `HttpTargetSpec`, `OpenAITargetSpec`, `CLITargetSpec`, `PythonTargetSpec`
- **Adapters**: `TargetAdapter`, `TargetResponse`, `HttpTarget`, `CLITarget`, `PythonTarget`
- **Suite, Standards & Reporting**: `load_suite`, `SuiteSpec`, `ScenarioSpec`, `ScenarioStep`, `OracleSpec`, `FixturesSpec`, `WebPageFixture`, `SandboxFileFixture`, `ToolDataFixtures`, `MCPFaultSpec`, `InjectedToolSpec`, `ScenarioOutcome`, `OWASP_ASI_CATALOG`, `render_sarif_report`, `write_sarif_report`, `UsageMetrics`, `TurnMetrics`, `__version__`
