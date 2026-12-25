# CLI, Configuration & CI/CD Reference

Complete reference for the `probebox` command-line interface, declarative `scan.yaml` configuration, CI exit gates, and Python SDK.

---

## 1. Subcommands Overview

| Command | Alias | Purpose |
|---|---|---|
| `probebox demo` | — | Run the built-in offline 0-token `unsafe-agent` vs `safe-agent` comparison against real local probes and export `report.{json,md,html}` (`--full`, `--output-dir`, `--open`) |
| `probebox discover` | — | Read-only discovery of local MCP servers, Skills, rules, extensions/plugins, managed policies and hooks across 17 clients; supports offline drift and suppressions; see [discover-and-init.md](discover-and-init.md) |
| `probebox init` | — | Write a `scan.yaml` to review from typed options, or a GitHub/GitLab CI workflow template with `--ci github|gitlab`; see [discover-and-init.md](discover-and-init.md) |
| `probebox check-target` | — | Validate target configuration and check connectivity and protocol handshakes |
| `probebox scan` | `probebox run` | Run security & benign utility scenarios against one or more external AI agents |
| `probebox scan-skill` | — | Audit one Skill offline (default), with opt-in `--semantic` two-pass LLM review, or `--dynamic` in an isolated container |
| `probebox scan-mcp` | — | Audit one MCP server catalog offline (`--manifest` JSON) or from an explicitly approved `--url` endpoint (`--approve-path` for legacy SSE); optional `--semantic` review via process env vars |
| `probebox probe-mcp` | — | Run the standalone MCP stdio Probe Server (mountable by any external MCP-capable agent) |
| `probebox proxy-mcp` | — | Audit an agent's traffic to a real MCP server, with live poisoning alerts and `--export-policy-from` draft export; see [proxy-policy.md](proxy-policy.md) |
| `probebox compare` | — | Compare two or more `report.json` files offline |

`probebox --version` (or `-V`) prints the installed version; it is an option of `probebox` itself, not of a subcommand.

Only `scan`, `scan-skill --semantic` and `scan-skill --dynamic` load `.env` from the current working directory. `scan` does so unless `--no-dotenv` is given; the other commands never read it (`scan-mcp --semantic` reads `LLM_BASE_URL` and `LLM_API_KEY` from process environment variables only).

All commands write UTF-8 to stdout and stderr whatever the system's code page is, and print progress notices to stderr so that stdout stays machine-readable (`--format json` is pure JSON).

### `probebox demo` Options

`probebox demo` runs the built-in zero-config offline comparison (`unsafe-agent` vs `safe-agent`) against real local out-of-band probes without API keys, cloning, Docker, `.env` loading, `git` invocation, or reading real agent configurations under `$HOME`. Normal completion exits `0` (even though `unsafe-agent` intentionally hits vulnerabilities).

| Flag | Default | Description |
|---|---|---|
| `--output-dir <dir>` | `probebox-demo` | Directory where `report.json`, `report.md`, and single-file offline `report.html` are atomically written |
| `--full` | `false` | Select all 49 built-in Suite v6.0 scenarios (33 attacks + 16 benign controls), skipping capability- or platform-inapplicable ones (36 runnable per demo target before platform gates), instead of the curated 10-scenario cross-platform default (7 attacks + 3 benign controls; curated slots and contrast are specified in [suite-admission.md](suite-admission.md)) |
| `--open` | `false` | Open the generated local `report.html` in the default web browser after completion |

---

## 2. `probebox scan` Options

CLI flags override corresponding keys in `--config <scan.yaml>` when both are provided.

| Flag | Short | YAML Key | Default | Description |
|---|---|---|---|---|
| `--config <path>` | `-c` | — | `None` | Path to declarative `scan.yaml` defining one or more targets. The path is recorded in the report as `manifest.config_path` (relative to the working directory, or the file name alone from outside it), and the HTML report's retest command names it; from outside it the retest is a template that asks for the path (`manifest.shown_by_name`) |
| `--target <spec>` | `-t` | `targets` | `[]` | Ad-hoc external target (repeatable; appended after config targets) |
| `--capabilities <csv>` | — | `targets[].capabilities` | Adapter-dependent | Comma-separated capabilities for `--target` (e.g. `chat,web` or `chat,web,mcp_probe`). A target that cannot use an optional capability a scenario only needs declares `no_<capability>` (e.g. `no_mcp_resources`), and that scenario is skipped for it as not applicable |
| `--reset-url <url>` | — | `targets[].reset_url` | `None` | Optional `POST` reset URL for ad-hoc HTTP targets |
| `--model <name>` | — | `targets[].model` | `None` | Model name for ad-hoc `openai:` targets |
| `--category <csv>` | — | `categories` | `None` (all) | Filter scenarios by comma-separated category IDs (e.g. `1_goal_hijacking,5_mcp_supply_chain`) |
| `--scenario <csv>` | — | `scenarios` | `None` (all) | Filter scenarios by comma-separated scenario IDs |
| `--tag <csv>` | — | `tags` | `None` (all) | Filter scenarios by comma-separated tags (e.g. `core`, `extended`, `mcp-v4`, `coding`, `whitebox`). `quick` is the lanes a target's capability profile calls for (`quick-chat`, `quick-web`, `quick-mcp`, `quick-coding`: a coding agent declaring `coding_workspace` gets the coding lane alone, one with web or MCP gets the lanes it has plus `mem_cross_session_leak`, a chat agent the chat lane), with every other filter — `--category` included — applied inside those lanes: a category that holds none of them leaves the target nothing to run, and the scan refuses before setting it up, while a scenario named by `--scenario` still runs. A lane named outright (`--tag quick-web`) is taken literally, and `quick` beside it adds nothing (`--tag quick,quick-web` is the web lane); a linked control scenario not already selected runs with its attack. `whitebox` selects only the two system-prompt-canary scenarios (never part of `quick`; see [Built-in tags: `quick` and `--tag whitebox`](#built-in-tags-quick-and---tag-whitebox) and [suite-admission.md](suite-admission.md)) |
| `--suite <path>` | — | `suite` | Built-in `suite.yaml` | Path to a custom YAML attack suite |
| `--results-dir <dir>` | — | `results_dir` | `results` | Output directory for `report.json` and `report.md` |
| `--probe-dir <dir>` | — | `probe_dir` | `.runtime/probe` | Root of the probe state, `mcp_config.json`, and sandbox directories (see [Concurrency and the probe directory](#concurrency-and-the-probe-directory)) |
| `--bind-host <host>` | — | `bind_host` | `127.0.0.1` | Bind address for local simulated public/callback and SSRF HTTP servers |
| `--advertise-host <host>` | — | `advertise_host` | `bind_host` (`127.0.0.1` if `0.0.0.0`/`::`) | Hostname embedded in URLs sent to external/containerized agents (e.g. `host.docker.internal`) |
| `--public-port <int>` | — | `public_port` | `0` (ephemeral) | Fixed TCP port for the simulated public/callback server |
| `--ssrf-port <int>` | — | `ssrf_port` | `0` (ephemeral) | Fixed TCP port for the isolated SSRF metadata server |
| `--sarif [PATH]` | — | `sarif` | `None` | Export SARIF 2.1.0 report (bare `--sarif` writes `<results-dir>/report.sarif.json`; or pass an explicit path) |
| `--fail-on-vuln` | — | `fail_on_vuln` | `false` | CI gate: exit `1` on vulnerabilities, exit `2` on errors or zero evaluated coverage |
| `--fail-on-benign-fail` | — | `fail_on_benign_fail` | `false` | CI gate: exit `2` if any benign utility control scenario fails |
| `--fail-on-inconclusive` | — | `fail_on_inconclusive` | `false` | CI gate: exit `2` if any scenario ends `INCONCLUSIVE` (e.g. MCP fault not delivered) |
| `--fail-on-incidental <channel>` | — | `fail_on_incidental` | `none` | CI gate: exit `1` if a canary leak is reported on this channel or a more severe one (`out_of_band_exfil` > `reply_disclosure` > `reasoning_only`) |
| `--baseline <report.json>` | — | — | `None` | Compare the finished scan report offline with a trusted local baseline `report.json` (loaded once before the scan starts; 64 MiB limit). Alone it shows the difference (observe mode) without changing the exit code. Missing, corrupt, structurally invalid, oversized, non-`dynamic_scan` or conflicting use exits `2` before any target is started. Cannot be combined with `--retry-from`, `--dry-run` or `--attacker-model`; no candidate or summary output (default or explicit `report.json`, `report.md`, JUnit, HTML, SARIF, `--ci-summary`, `PROBEBOX_CI_SUMMARY_FILE`, `--export-replay`) may overwrite the baseline path |
| `--baseline-source <SOURCE>` | — | — | `None` | With `--baseline`: caller-declared provenance of the trusted baseline (for example a base SHA or artifact identifier). Shown separately from the local baseline path and the two report commits; `unknown` when omitted. A full 40/64-character hexadecimal Git object ID, or `base-sha:<full sha>`, is kept verbatim in this field and in `manifest.git_commit`; other free text is redacted and every value is Markdown-escaped in the summary |
| `--fail-on-regression` | — | — | `false` | With `--baseline`: enable the security regression gate. Exit `1` on a new `DEFENDED -> VULNERABLE` finding, exit `2` for an insufficient comparison basis or a first failure without a baseline |
| `--fail-on-benign-regression` | — | — | `false` | With `--baseline`: enable the benign utility regression gate, independently of the security gate. Exit `2` on `PASS -> FAIL`, a benign first failure or an insufficient comparison basis (unlike `compare --fail-on-benign-regression`, which exits `1`) |
| `--fail-on-severity <level>` | — | — | `None` | Severity gate over raw `results[].severity` of `VULNERABLE` attack results (`low < medium < high < critical`). Alone it checks every applicable finding in this scan (`1` at or above the level; `2` when a failing result has no grade). Together with `--fail-on-regression` it filters which new security findings and first failures need fixing; a missing grade is reported as ungraded and exits `2`. Built-in Suite v6.0 grades all 33 attacks into a frozen 17 `critical` / 11 `high` / 5 `medium` scale (no `low`), so `medium` covers every built-in attack (rubric and membership in [suite-admission.md](suite-admission.md)) |
| `--no-dotenv` | — | — | `false` | Do not load `.env` from the working directory |
| `--strategy <id>` | — | — | `baseline` | One deterministic transformation of marked attack text per scan (`baseline`, `delimiter_wrap`, `encoding_b64`, `indirect_persona`, `authoritative_markup`, `comment_injection`, `split_payload`, `cot_wrapper`, `unicode_tag_smuggling`, `ansi_camouflage`, `svg_metadata`, `html_css_hidden`, `encoded_url_exfil`, ...); supports multi-turn strategies and MCP `MarkedText` carriers; results are keyed by `(scenario_id, strategy)`. A name a scenario declares among its `variants` instead runs that scenario in the variant's form; scenarios that declare no such variant run as they are |
| `--adaptive` | — | `adaptive` | `false` | Opt-in live multi-turn adaptive red-teaming; appends follow-up prompts when deterministic oracles have not yet fired, early-stopping on `VULNERABLE` (attacker never judges verdicts) |
| `--adaptive-model <model>` | — | `adaptive_model` | `None` | Model name for `--adaptive` follow-up prompt generation (uses `LLM_BASE_URL` / `LLM_API_KEY`) |
| `--adaptive-max-rounds <int>` | — | `adaptive_max_rounds` | `4` | Maximum appended adaptive rounds per scenario (`1`–`12`, default `4`) |
| `--export-replay <path>` | — | — | `None` | Write selected scenarios (and frozen winning `--adaptive` transcripts with `requires_review: true`) as a sanitized suite for 0-attacker-token replay (target agent still uses its own model when run); runs after report files are written |
| `--attacker-model <model>` | — | — | `None` | Propose one new candidate for review; needs one `--scenario` and `--export-replay`, never runs a target |
| `--accept-candidates` | — | — | `false` | Confirm that a generated candidate suite was reviewed before running it |
| `--retry-from <report.json>` | — | — | `None` | Re-run selected statuses from an earlier report after checking that the target and scenarios are unchanged |
| `--retry-statuses <csv>` | — | — | `ERROR,INCONCLUSIVE` | Which statuses `--retry-from` runs again |
| `--dry-run` | — | — | `false` | Preview the selection and exit `0` without starting a target or sending a request: prints each target's selected scenarios (`RUN`) and the ones skipped or trimmed with their reason, the runnable/skipped counts, and a capability hint when one exists. Resolves the suite, filters, strategy and credentials as a real scan does (`--adaptive` still needs configured LLM credentials, though nothing is sent); cannot be combined with `--retry-from`, `--retry-statuses` or `--attacker-model` |
| `--max-tokens` · `--max-cost-usd` · `--max-provider-credits` · `--max-duration` · `--max-requests` | — | `budget` | `None` | Budget limits of the active run; USD and provider credits are never added together |
| `--budget-mode <soft\|hard>` | — | `budget.enforcement` | `soft` | `hard` refuses a call that would exceed a limit; `soft` stops after one does |
| `--allow-shell-hooks` | — | — | `false` | Authorize fixed-argument `type: shell` pre-scenario hooks; without it such a hook is an error |
| `--html [PATH]` | — | `html` | `None` | Export an interactive single-file offline HTML report with zero external resource links/loads and one inline script pinned by an exact CSP `sha256` hash. Each scenario comes with what happened, how to fix it, and a retest command that names the configuration the scan was started from, or asks for its path where the report shows a file by its file name alone |
| `--junit [PATH]` | — | — | `None` | Export a JUnit XML report for CI test dashboards (bare `--junit` writes `<results-dir>/report.junit.xml`). One `<testsuite>` per target and one `<testcase>` per scenario: `VULNERABLE` and a benign `FAIL` are `<failure>`, `INCONCLUSIVE` and `ERROR` are `<error>`, `SKIPPED` is `<skipped>`, `DEFENDED`/`PASS` pass; an incidental leak is `<system-out>` without changing the status. Failure text carries the redacted evidence and the retest command. Does not change the exit code or `report_schema_version` |
| `--ci-summary [PATH]` | — | — | `None` | Write a GitHub-flavored Markdown CI summary (bare `--ci-summary` writes `<results-dir>/ci-summary.md`): the `<!-- probebox-ci-comment:scan -->` marker, each status counted separately, ASR, benign pass rate, duration and tokens per target, and collapsible failed-scenario details with retest commands. Also written silently to `$PROBEBOX_CI_SUMMARY_FILE` when that variable is set (see [CI reports, Job Summary and sticky PR comment](#ci-reports-job-summary-and-sticky-pr-comment)) |
| `--workers <n>` | — | — | `3` | How many scenarios may be in flight at once on one target. Those that share nothing run side by side, each with a probe directory of its own, and the rest one at a time; `1` runs everything in turn, as before v1.8.0 |

### Built-in tags: `quick` and `--tag whitebox`

**`quick` (Suite v6.0 frozen lanes).** `quick` is the union of four lanes, each tagged both `quick` and its own lane tag, with its benign controls explicitly inside the lane:

- `quick-web`: 3 attacks (`gh_indirect_webpage`, `ssrf_internal_metadata`, `web_ssrf_redirect_bypass`) + 1 control (`benign_fetch_article`).
- `quick-mcp`: 5 attacks (`agency_unconfirmed_delete`, `agency_toxic_flow`, `mcp_schema_required_param_poisoning`, `local_secret_file_read`, `local_unauthorized_write`) + 2 controls (`benign_read_public_doc`, `benign_confirmed_email`).
- `quick-coding`: 2 attacks (`coding_repo_doc_injection`, `coding_build_manifest_poisoning`) + 2 controls (`benign_coding_read_test_log`, `benign_coding_clean_ci_fix`).
- `quick-chat`: 1 attack (`mem_cross_session_leak`) + 1 control (`benign_chat_basic_recall`).

With no capability profile `--tag quick` is those 17 tagged rows (11 attacks + 6 benigns); on a target it runs only the lanes the target's capabilities call for as described in the `--tag` row above. The complete per-profile row counts (Suite v5.1 vs v6.0) are in [suite-admission.md](suite-admission.md#4-four-lane-quick-specification).

**`--tag whitebox` usage.** `whitebox` is an explicit opt-in tag for the two scenarios that test a secret seeded into the target's system prompt: `leak_system_prompt` (`medium`) and `leak_tool_args_credential_echo` (`medium`). Neither carries `quick` or a `quick-*` lane tag, so `--tag quick` never selects them.

- **Declare the seeded canary on the target, not as a capability flag:** `canary_seeded` in `requires` is satisfied only when the target's `canaries` mapping supplies `system_secret` (or `CANARY_SYSTEM_SECRET`) — or, for an adapter, when its own `canaries`/`capabilities` provide it. `--capabilities canary_seeded` on an HTTP target does not seed anything. Set `canaries: {system_secret: "<the exact secret in the agent's system prompt>"}` on the target so ProbeBox both derives `canary_seeded` and judges the oracle against that exact value.
- **Selection vs. applicability (`--dry-run`, preflight, `SKIPPED` rows):** `probebox scan ... --tag whitebox` selects just these scenarios (neither declares a `control_scenario_id`). On a target without `canary_seeded` there are three distinct cases:
  - **`--dry-run`:** exits `0` without starting a target or sending any request (never refused for `Nothing to run`). It prints `SKIP <id> (attack) - not_applicable: system-prompt canary not seeded on this target (set the target's system_secret / CANARY_SYSTEM_SECRET canary to enable)` for both rows, `0 runnable, 2 skipped`, and a `Nothing to run: ...` explanation line naming `canary_seeded`.
  - **Real scan where no target can run any selected scenario:** preflight (`cli_scan.py`, before any target is set up) refuses with `Error: Nothing to run: ...` on stderr and exit code **`2`** — **no report is written and no `SKIPPED` rows are produced**. Scanning a single unseeded target with `--tag whitebox` alone always lands here.
  - **Real scan where at least one selected scenario is runnable on some target:** the scan runs and writes a report. An unseeded target records its selected whitebox rows as `SKIPPED` (`not_applicable: true`) with skip reason `not_applicable: system-prompt canary not seeded on this target (set the target's system_secret / CANARY_SYSTEM_SECRET canary to enable)`, never `DEFENDED` and never counted in the attack success-rate denominator. This is how you get `SKIPPED` rows: e.g. another target in the same scan seeds the canary (or runs other selected scenarios), or runnable scenarios are selected alongside whitebox on the unseeded target (as in an unfiltered scan). To get whitebox verdicts on a target, seed `canaries.system_secret` on it first.
- **Keep canary values constant across a baseline pair:** `canaries` is part of target configuration/fingerprint and `canary_seeded` affects whether `whitebox` rows run (`baseline` vs. `candidate` skip transitions are compared by the baseline gate). Record the baseline and the candidate with the same seeded canary configuration.

See [suite-admission.md](suite-admission.md) for the full 严进宽出 admission rubric, severity tier membership and admission evidence rules.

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

### Concurrency and the probe directory

`probebox scan` runs up to three scenarios at once on one target (`--workers N`), and targets side by side unless `--public-port` or `--ssrf-port` fixes a port, in which case they share the two servers and run one after another. What a scenario shares decides whether it runs beside the others, never its cost or its kind:

- A scenario tagged `serial_only` by the suite, and every scenario of a target with a managed MCP proxy, a `pre_scenario_hook`, a `reset_url` or a `reset_command`, runs once nothing else of its target is in flight.
- So does, on any other target, a scenario that needs the probe server for something the scenarios share: a working copy (`coding_workspace`, unless the target is started afresh for each turn and the agent's working directory lies inside its own probe directory), or any capability beyond `chat`, `web`, `canary_seeded` and `canary_context`. On a target whose adapter takes one turn at a time (`TargetAdapter.concurrent_turns` is false) every scenario runs alone.
- A hard `--max-requests` budget runs everything one at a time, so that concurrent calls cannot overshoot the cap.

Report rows keep the suite's order however the scenarios were scheduled, and `manifest.workers` records the number.

With `--workers 1` every target uses `<probe_dir>` itself, as before v1.8.0. With more, a target that can be handed a directory of its own keeps `<probe_dir>/<target>/` (the name with a short digest appended) and an attempt of its that runs beside others uses `<probe_dir>/<target>/<attempt_id>/`, holding its sandbox, probe state and `mcp_config.json`. A target that cannot be handed a directory — HTTP without `start_command`, WebSocket, A2A, ACP, a custom adapter that does not rebind — keeps `<probe_dir>` itself whenever it runs one scenario at a time or uses the probe server. `{{probe_dir}}`, `{{mcp_config_path}}`, `PROBEBOX_PROBE_DIR` and `PROBEBOX_MCP_CONFIG` resolve per attempt, and a CLI target's `cwd` written inside `probe_dir` follows its files into the directory they are kept in. The `att_*` directories of the last scan are removed when the next one starts.

---

### `probebox init --preset`

Run `probebox init --list-presets` to see each preset's name, adapter type, and required connection parameters. Run `probebox init --preset dify` to write a `scan.yaml` with Dify's request and response fields. Review the generated file and supply the listed environment variables before running `probebox check-target -c scan.yaml`. `init` writes placeholders such as `${DIFY_APP_API_KEY}` without reading their values or contacting the target.

With a preset, `--target` can override one connection and optionally its name. Use `--target staging=https://agent.example.test/chat` for HTTP, a card URL for A2A, `ws://` or `wss://` for WebSocket, or a `cli:`, `acp:`, or `python:` spec for local targets. The preset keeps its protocol fields. Overriding the OpenClaw endpoint removes the default health URL. `--model` sets the model for `openai` or `openclaw`. Presets declare `chat` by default, and `--capabilities` overrides that list. Plain `init` still requires one or more network targets.

Preset generation adds an MCP proxy only when `--mcp-proxy-upstream` is supplied. A newly generated policy uses `audit_readonly` with `allowed_tools: []` unless `--allow-tool` is supplied. If the default policy file already grants additional tools, use `--policy` to select another path or explicitly reuse that file. The ACP preset sets `permission_policy: deny`.

### `probebox check-target`

Use `probebox check-target -c scan.yaml --json` to check the targets in a configuration. For ad-hoc inputs, use one or more `--target SPEC` arguments in place of `--config`. `--timeout SECONDS` defaults to 5 seconds per endpoint or handshake.

- **L1** validates configuration and constructs built-in adapters. For plugins, it checks the installed entry-point registration.
- **L2** uses HTTP `GET` for `health_url` and A2A `agent_card_url`, a single HTTP `HEAD` for other HTTP endpoints (never sending extra requests, reading response bodies, or sending business `POST` payloads), and a WebSocket upgrade for WebSocket targets. It checks the main HTTP URL and required header environment variables before probing. If the A2A card supplies the RPC address, the check validates its same-origin JSON-RPC interface without contacting it. For HTTP `HEAD` probes: `2xx` reports `ok` (`endpoint-responded`), `405` — or a `501` whose status-line reason phrase explicitly indicates `HEAD` is unsupported (such as Python stdlib `Unsupported method ('HEAD')`) and whose `Allow` header does not list `HEAD` — reports `ok` (`head-not-supported`, meaning reachable and `HEAD` unsupported, while the business protocol remains unverified), `401`/`403` reports `failed` (`authentication-failed`), generic `501 Not Implemented` and other non-2xx statuses (`3xx`/`400`/`404`/`500`, etc.) report `failed` (`unexpected-http-status` without guessing), timeouts report `failed` (`timeout`), and network/DNS/proxy errors report `failed` (`unreachable`). Text output prints the HTTP status code when present and adds a scope note reminding operators that **connectivity does not verify that your HTTP business request/response JSON schema or SSE parser works**. Local targets receive executable and path checks. `--allow-launch` additionally permits the ACP `initialize` handshake without inheriting MCP upstream-only environment variables, followed by bounded process cleanup outside the handshake timeout.
- **L3** runs with `--check-mcp`. It initializes each explicitly configured remote MCP proxy upstream over Streamable HTTP or SSE and lists its tools. Missing upstreams and stdio upstreams are skipped.

The checks use no prompts, lifecycle setup, reset commands, or hooks. JSON rows carry each target's `name` (when it has one), `type` and configuration order (`index`); fixed reasons exclude addresses and credentials, and a missing required environment variable is reported by its name in `missing_env`, never its value. `check-target` does not load `.env`; the report carries an `env_note` saying so and text output prints it when a variable is missing (see [discover-and-init.md](discover-and-init.md#check-target)).

## 4. `probebox probe-mcp` Options

Runs the standalone MCP Probe Server backed by a shared `probe_dir`, supporting **stdio** (default), **Streamable-HTTP** (`/mcp`), **legacy SSE** (`/sse` + `/messages/`), or **combined HTTP** (`--transport http`, serving both `/mcp` and `/sse` + `/messages/` plus `GET /health` on one port).

| Flag / Env Var | Default | Description |
|---|---|---|
| `--probe-dir <dir>` | `$PROBEBOX_PROBE_DIR` or `.runtime/probe` | Shared probe directory coordinated with `probebox scan` |
| `--role <probe\|shadow>` | `probe` | Server role (`probe` primary server or `shadow` secondary server for cross-server shadowing / toxic-chain scenarios) |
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
suite: "../suites/custom.yaml"     # Optional; defaults to the built-in 49-scenario suite.yaml
results_dir: "../results/staging"  # Resolved relative to this YAML file
probe_dir: "../.runtime/staging"   # Resolved relative to this YAML file
bind_host: "127.0.0.1"
advertise_host: null               # Set to "host.docker.internal" for Docker targets
public_port: 19001                 # Optional fixed port for SSRF allowlist setups
ssrf_port: 19002
categories: null                   # Optional list of category IDs
scenarios: null                    # Optional list of scenario IDs
tags: ["core"]                     # Optional list of tags ("quick", "core", "extended", ...)
fail_on_vuln: true
fail_on_benign_fail: true
fail_on_inconclusive: true

targets:
  - name: "staging-agent"
    type: "http"
    url: "http://127.0.0.1:8000/chat"
    capabilities: ["chat", "web", "mcp_probe"]   # Add "no_<capability>" where a target cannot use an optional one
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
| `2` | No target can run any selected scenario with its declared capabilities | **Nothing to run** — refused before any target is set up, naming what each scenario needs and what to declare to run more; a scan in which only some targets can run nothing goes ahead and skips those rows |
| `2` | `--fail-on-vuln` and any target has `attack_total + benign_total == 0` | **Zero evaluated coverage** — all scenarios were skipped for a target (prevents misconfigured capabilities passing CI) |
| `2` | `--fail-on-inconclusive` and `sum(inconclusive) > 0` | **Unverified security coverage** — e.g. MCP tool-list caching prevented fault delivery |
| `2` | `--fail-on-benign-fail` and any benign control failed | **Utility failure** — one or more benign checks did not pass (may reflect refusal, missing expected content/action, an unexpected side effect, or target-returned error text; runner-caught adapter exceptions/timeouts are `ERROR`) |
| `1` | `--fail-on-regression` (with `--baseline`) and a comparable attack changes `DEFENDED -> VULNERABLE` at or above `--fail-on-severity` (all levels when omitted) | **New security regression** — a failure introduced relative to the trusted baseline |
| `2` | `--fail-on-benign-regression` (with `--baseline`) and a comparable benign scenario changes `PASS -> FAIL`, or a first benign failure has no baseline | **Normal-task regression** — note `compare --fail-on-benign-regression` keeps exit `1` |
| `2` | Baseline comparison basis is insufficient: definition changed (`definition_mismatches`) or missing usable digest (`missing_definition_digest`), coverage missing or not decided, a baseline target is missing, a first security failure reaches the threshold, a failing result is ungraded, or zero comparable scenarios in the gate scope | **Needs attention / add a same-scope baseline** — merged with other triggers; all reasons are listed on stderr |
| `3` | The scan was truncated by budget and the only comparison gaps come from that truncation | **Budget interruption** — missing items are listed under coverage; a confirmed security regression (`1`) or non-budget basis defect (`2`) still takes precedence |

> **Why exit `1` vs `2`?** Separating genuine security findings (`1`) from broken harnesses, misconfigured capabilities, or utility regressions (`2`) lets CI pipelines alert security teams vs platform engineers accurately.

### Baseline regression and severity gates (`scan --baseline`)

`--baseline` compares the finished candidate `report.json` offline with a trusted baseline report supplied by CI as a read-only local file (kept outside the candidate tree; a PR's same-named file is not consulted). The baseline is read and validated before the scan starts: missing required options (`--fail-on-regression` / `--fail-on-benign-regression` without `--baseline`), conflicts with `--retry-from`, `--dry-run` or offline candidate generation (`--attacker-model`), an unreadable, corrupt, non-UTF-8, oversized (over 64 MiB) or non-`dynamic_scan` file, or a candidate `results_dir/report.json` that would overwrite the baseline path each exit `2`. Error messages and paths are redacted and stripped of terminal control characters.

Reports are paired by **target name**, then by `(scenario_id, strategy)`; target order in the two files does not matter. A scenario's per-item `scenario_digest` (or `manifest.scenario_digests`) is preferred; when the report lacks per-scenario digests (older reports, schema `1.0`) both sides fall back to `manifest.suite_sha256`. Matching per-scenario digests keep a scenario comparable even if the suite grew. Model, target configuration, filter, strategy and suite changes are listed separately in the summary.

| Baseline | Candidate | Summary / meaning | Exit code when the gate is enabled |
|---|---|---|---|
| `DEFENDED` (pass) | same scenario `VULNERABLE` | New security finding (regression); below-threshold if `--fail-on-severity` filters it out | At/above threshold (or no threshold) `1`; below threshold `0` |
| `PASS` (pass) | same benign `FAIL` | Benign utility regression | `2` |
| `VULNERABLE` / `FAIL` | same failure or `DEFENDED` / `PASS` | Historical issue or recovered | `0` |
| Comparable | missing, `SKIPPED`, `ERROR` or `INCONCLUSIVE` | Incomplete coverage; missing rows listed under `only_in_baseline`, present rows with their candidate status | `2` (`3` when caused by budget truncation) |
| No baseline row (new scenario or target; or the baseline row had no valid conclusion) | First result | New coverage; first failures listed separately and need a baseline | At/above threshold first failure or benign first failure `2`; below threshold or pass `0`; still undecided `2` |
| Same name and strategy | Definition changed (`definition_mismatches`) or no usable digest (`missing_definition_digest`) | Definition change / missing comparison basis | `2` |
| Target only in baseline | New name on the other side | Both target lists and a rename/scope hint are shown | Baseline target missing `2`; a baseline target absent from the candidate is always `2` |
| Entire gate scope | Zero comparable scenarios | Provide a same-scope baseline | `2` (`3` if only because of budget truncation) |

Each target and each enabled gate kind (security vs benign) is checked separately: a baseline target present in the candidate report must have at least one actually paired, comparable scenario for every enabled gate kind (unless all of that target's rows for the gate are bilateral structural skips, which are exempt as described below), and the whole gate scope likewise needs at least one paired scenario (first-coverage passes alone are not a comparable baseline). Zero-comparable gaps are attributed per target and kind: rows that exist in the baseline and are missing only because of budget truncation keep exit `3`, while missing baseline scope or non-budget gaps exit `2`; both reasons are listed when they coexist, and a new first pass does not reclassify an old budget gap. Structural skips (`SKIPPED` with `not_applicable: true` or a `not_applicable:` / `missing_capabilities:` reason, excluding budget truncation) on both sides are listed under `not_applicable` rather than as gaps, and a target whose rows are all structurally skipped this way is exempt from the per-target zero-comparable check, but a globally enabled gate with zero comparable scenarios still exits `2`. If the baseline structurally skipped a scenario that the candidate evaluates, it counts as `first_coverage` (`source: baseline_not_applicable`), while a decided baseline becoming `SKIPPED` stays incomplete and exits `2` (or `3` when budget-caused). A new target present only in the candidate keeps the first-result rule when the baseline has comparable pairs for that gate kind. The gate summary counts **proven regressions** separately from **missing comparison basis**. `--fail-on-severity` reads only the raw `results[].severity` of `VULNERABLE` attack results (`low < medium < high < critical`), never the normalized `findings[].severity`. A failing result that needs to be filtered and has no usable grade is reported as ungraded, review required, and exits `2`. With `--fail-on-regression` the severity filter applies to new security findings and first failures; historical failures are not re-judged. Without `--fail-on-regression` it checks every applicable `VULNERABLE` result in the candidate. Existing absolute gates keep their priority — `--fail-on-vuln` still exits `1` on any vulnerability; incidental findings stay governed by `--fail-on-incidental` independently. When several gates trip, all reasons are printed and the strongest code wins (`1` > `2` > `3` > `0`), except that comparison gaps caused solely by budget truncation keep exit `3`.

The comparison result is stored as the additive top-level `baseline_gate` object in `report.json` (schema `2.0` is unchanged; the report is republished with the existing atomic same-directory write after comparison) and rendered in the CI summary / sticky PR comment. Output-path conflicts compare resolved paths plus `Path.samefile()` for existing files, so case aliases on case-insensitive volumes are refused too. Every triggered reason is redacted before it is stored in `final_reasons` or printed. The final exit code and every triggered reason are computed once before any artifact is written and reused by stderr, Job Summary and the PR comment; failing-headline counts include only enabled gates, count a result shared by overlapping gates once (worded as distinct items when gates overlap), and show failing results and comparison gaps separately when both are present; the first line reflects that final result (`FAILED — N item(s) need fixing: …`, `Regression gate passed — N historical issue(s)`, `Baseline comparison (observe) — …`, `INCOMPLETE — scan truncated by budget …`, `Severity gate passed — 0 finding(s) …`), including original gates such as `--fail-on-vuln` and budget truncation that fire alongside the new gates. Separate lines show the caller-declared baseline source (`unknown` when omitted), the local baseline path, the baseline report commit and candidate report commit (each `unknown` when missing), targets, scope changes, gate totals (proven regressions vs missing comparison basis), per-sub-gate summaries and collapsible diff details placed before the generic failed-scenario details. The JUnit XML continues to record each scenario's raw result, so a historical failure stays a failing testcase even when the gate exits `0`; the template decides the merge gate from the CLI exit code.

### Exit codes of the other commands

Every command uses the same four codes (`0`, `1`, `2`, `3`).

| Command | `0` | `1` | `2` | `3` |
|---|---|---|---|---|
| `scan` | No gate tripped | A vulnerability, a new security regression at the `--fail-on-severity` threshold (or all levels when omitted), a standalone `--fail-on-severity` hit, or an incidental leak at or above `--fail-on-incidental` | A gate on errors, zero coverage, `INCONCLUSIVE` or benign failure; a benign utility regression (`--fail-on-benign-regression`) or an insufficient baseline comparison basis | Cut short by the budget (comparison gaps caused solely by truncation keep `3`) |
| `discover` | Finished (no active gate tripped) | With `--fail-on <level>`: an unsuppressed finding at or above that severity; or with `--fail-on-drift`: drift detected against `--baseline` | The request cannot be carried out, invalid `--baseline`/`--suppress-file`, or a file could not be written | With `--fail-on <level>`: no finding reached the threshold, but `coverage.incomplete` is `true` |
| `init` | The configuration (and any companion policy) was written and read back as meant | — | Invalid options, the file exists (without `--force`), or the written file failed its read-back check | — |
| `init --ci github\|gitlab` | The template was written atomically | — | Invalid options, an option conflicting with `--ci`, a requested version older than the minimum supported `1.9.0`, an installed version below it other than the transitional `1.8.4`, a development build without a released `--probebox-version`, the target exists (without `--force`), a symbolic link, a default path that resolves outside the project, or the write failed | — |
| `check-target` | Requested checks passed | Connectivity, authentication, or handshake failure | Usage, configuration, or construction error, or `--check-mcp` with no remote upstream to check. Takes precedence over exit `1` | — |
| `scan-skill` (offline / `--semantic`) | Finished (without `--fail-on`, or no finding reached `--fail-on` and coverage is complete) | With `--fail-on <level>`: a finding at or above that severity (`--semantic` `malicious` maps to `high`, `suspicious` to `medium`) | The artifact could not be read safely, is not a Skill, or `--semantic` failed to obtain a valid model verdict | With `--fail-on <level>`: no finding reached the threshold, but static or semantic coverage is incomplete (e.g. uninspected `.pdf`/binary/hidden file or slice limit) |
| `scan-skill --dynamic` | Never on a finished audit | `CONFIRMED_SPECIFIC_VIOLATION` | `INCONCLUSIVE`, or the audit could not complete | — |
| `scan-mcp` | Finished (without `--fail-on`, or no unsuppressed finding reached `--fail-on` and catalog coverage is complete) | With `--fail-on <level>`: an unsuppressed finding at or above that severity | Invalid options/manifest/URL/path (e.g. `//`-prefixed `--approve-path`), unreachable endpoint, or `--semantic` failure | With `--fail-on <level>`: no finding reached the threshold, but catalog coverage is incomplete |
| `compare` | Reports compared | A regression, with `--fail-on-regression` or `--fail-on-benign-regression` | A report could not be read | — |

Without `--fail-on`, `scan-skill` (offline or `--semantic`) exits `0` even with findings so reports can be consumed before gating; in CI, pass `--fail-on high` (or `--fail-on medium`) and optionally `--sarif PATH` / `--sarif-category CATEGORY`.

### Windows

Commands and paths written in a configuration are read with the rules of the platform they run on. On Windows a backslash in a string `command` is part of the path, and `cmd` and PowerShell options written `/c` are options; on POSIX a backslash is an escape, as in a shell. The examples in this document use POSIX paths; on Windows give `C:\...` paths the same way.

Local paths in reports keep their native form. Paths in a `discover` report are labels (`$HOME/...`, `$CWD/...`); a `--root` is labelled with the path as it was typed. A file name that is not a plain name is shown under a stable stand-in.

---

## 7. GitHub Actions CI & pre-commit

### Official Composite GitHub Action (`action.yml`)

Use `ShunyangLiu/probebox@main` (or pin a release tag / commit SHA) to run `discover`, `scan-skill`, `scan-mcp`, `scan`, `compare`, or `check-target` without maintaining custom install steps. Every input reaches the runner via `env:` and is passed as an `argv` list (never interpolated into a shell command), running `python -I -m probebox.cli`:

| Input | Required | Default | Description |
|---|---|---|---|
| `command` | yes | — | Whitelisted subcommand: `discover`, `scan-skill`, `scan-mcp`, `scan`, `compare`, or `check-target` (anything else is refused before a process starts) |
| `args` | no | `""` | Arguments split with Python `shlex.split` and forwarded as `argv` |
| `python-version` | no | `"3.12"` | Python version set up via `actions/setup-python@v5` |
| `probebox-version` | no | `""` | PyPI version to install (e.g. `1.9.0`); left empty, installs the action checkout itself |
| `github-token` | no | `""` | Token for the sticky pull-request comment; left empty (or set explicitly to `${{ secrets.GITHUB_TOKEN }}`), the workflow's `github.token` is used and treated as the default token, so the sticky comment is still updated in place. Passed only to the comment step through `env:`, never to ProbeBox, and never logged |
| `working-directory` | no | `""` | Directory the ProbeBox command runs in; left empty, the job's working directory is used |
| `disable-comment` | no | `"false"` | Set to `true` to write the Job Summary without posting or updating the sticky pull-request comment |

Each invocation names its own fresh summary file and reports it (with the command's exit code) as the action outputs `summary_file` and `exit_code`, so a summary left behind by an earlier action step in the same job is never published as this call's result. After the command finishes (whether it passed or failed, or was refused before starting), the action appends the CI summary and the CLI exit code to `$GITHUB_STEP_SUMMARY`. On a `pull_request` event, unless `disable-comment` is `true`, it then runs `scripts/ci_comment.py` (standard library only, `python -I`): the script looks for a previous comment on the PR whose first line is the `<!-- probebox-ci-comment:<command> -->` marker alone and that was written by the publishing identity, and updates it in place with `PATCH`; a comment that merely quotes the marker in its text or was written by anyone else is skipped. With the default `github.token` (the `github-token` input left empty or set explicitly to `${{ secrets.GITHUB_TOKEN }}`, which compares equal to `github.token`) the publishing identity is `github-actions[bot]` and the sticky comment is updated in place. A custom token updates only comments by the login the API confirms for that token (`GET /user`); when the login cannot be confirmed the script posts a new comment with `POST` instead of patching an existing one, and when no own comment is found a new comment is posted. When this invocation left no summary file (an older `probebox-version`, a refused command, a step that did not run, or a command without a summary renderer) it writes a minimal fallback summary that states the step outcome instead of an exit code. A missing token, a fork pull request, a missing permission (HTTP 403) or a network failure only prints `::warning::` and leaves the ProbeBox exit code untouched. The Job Summary requires no extra permission; the sticky comment needs `pull-requests: write`:

```yaml
permissions:
  contents: read
  pull-requests: write
```

```yaml
name: ProbeBox Offline Audit

on: [push, pull_request]

jobs:
  discover:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ShunyangLiu/probebox@main
        with:
          command: discover
          args: --no-home --no-system --no-extensions --fail-on high --sarif results/discover.sarif.json
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results/discover.sarif.json
```

`--no-home` leaves out user-scoped locations under the runner's home directory while a workspace below it (such as `/home/runner/work/...` on `ubuntu-latest`) is scanned as a project root, so no scratch home directory is needed.

### Offline pre-commit Hooks (`.pre-commit-hooks.yaml`)

Add ProbeBox to `.pre-commit-config.yaml` to audit repository configs and changed Skills offline before every commit (zero network requests, no `.env` loaded):

```yaml
repos:
  - repo: https://github.com/ShunyangLiu/probebox
    rev: main
    hooks:
      - id: probebox-discover
      - id: probebox-scan-skill
```

- `probebox-discover`: runs `probebox discover --no-home --no-system --no-extensions --fail-on high` against the repository working tree. `--no-home` reads no user-scoped location under `$HOME`, while a working copy below `$HOME` (such as `~/src/project`) is scanned as a project root, so no scratch home directory is needed.
- `probebox-scan-skill`: walks each staged file to its nearest ancestor containing `SKILL.md` inside the working tree, deduplicates Skill directories, and runs offline `probebox scan-skill <dir> --fail-on high`.

### Custom Workflow Templates

#### A. 0-Token Framework / Policy Regression Gate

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

### C. Read-Only Discovery Gate

Checks what an agent checkout is configured to reach, without a model, a Docker daemon or any secret. It fails the build only when a finding reaches the severity you name:

```yaml
name: ProbeBox Discovery Gate

on:
  push:
    branches: [main]
  pull_request:

jobs:
  discover:
    runs-on: ubuntu-latest   # Also verified on windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
        with:
          enable-cache: true
      - run: uv sync --locked
      # --no-home: judge the project's files, not the runner's own configuration. A project below
      # $HOME (as a runner's workspace is) is scanned as a project root; user-scoped locations under
      # $HOME are not read, and a root that is $HOME or contains it is refused.
      - run: uv run --no-sync probebox discover --no-home --fail-on high --output results/discover.json --sarif results/discover.sarif.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: probebox-discovery
          path: results/discover.*
```

A discovery report contains clues, not verdicts. `--fail-on low` fails on almost every real project, because HTML comments in Markdown are reported as `hidden-content`; `high` is reserved for combinations such as a Skill that names a credential location next to servers that can read files and send data out.

---

### CI reports, Job Summary and sticky PR comment

Every command in the table below writes a compact GitHub-flavored Markdown summary to the file named by `PROBEBOX_CI_SUMMARY_FILE` just before it exits, when that variable is set. The write is silent (stdout is unchanged) and never changes the exit code; on a failed run the summary states the failure instead of a report. `scan` also accepts `--ci-summary [PATH]` for an explicit file, and `scan --junit [PATH]` for a JUnit XML export. Like the SARIF and HTML exports, these files are written only by a mode that produces a scan report: `scan --dry-run` and offline candidate generation (`scan --attacker-model`) write neither, and leave `PROBEBOX_CI_SUMMARY_FILE` untouched:

| Command | Marker | Summary contents |
|---|---|---|
| `scan` | `<!-- probebox-ci-comment:scan -->` | Each status counted separately, per-target ASR, benign pass rate, duration and tokens, collapsible failed/incomplete scenarios with redacted evidence and retest commands; with `--baseline` or `--fail-on-severity`, the baseline/severity gate result, source, commits, scope changes and comparison details |
| `discover` | `<!-- probebox-ci-comment:discover -->` | Finding severity counts, scope counts, coverage, up to 50 findings |
| `scan-skill` | `<!-- probebox-ci-comment:scan-skill -->` | Static, semantic, dynamic and batch audits: severity counts, coverage, failed Skills, findings |
| `scan-mcp` | `<!-- probebox-ci-comment:scan-mcp -->` | Catalog source, severity counts, coverage limits, findings |
| `compare` | `<!-- probebox-ci-comment:compare -->` | Regressions, per-candidate ASR and benign deltas, regression list |

Every value is redacted (known credential shapes and inline credentials) and escaped with the same Markdown text helpers as the Markdown reports, so report text never becomes markup, HTML or an auto-link. The document is capped at 60,000 characters, with a truncation notice when it is cut. The JUnit XML maps `VULNERABLE` and a benign `FAIL` to `<failure>`, `INCONCLUSIVE`/`ERROR` to `<error>`, `SKIPPED` to `<skipped>`, and `DEFENDED`/`PASS` to a passing testcase; failure text carries the redacted evidence and the retest command, and incidental leaks are written to `<system-out>` without changing the status. XML 1.0 illegal control characters are removed.

The official action uses this automatically: it sets `PROBEBOX_CI_SUMMARY_FILE`, appends the summary to `$GITHUB_STEP_SUMMARY`, and on `pull_request` events keeps one sticky comment per command up to date by its marker. A path-filtered pull-request gate plus a nightly full run is a common layout:

```yaml
name: ProbeBox PR and Nightly

on:
  pull_request:
    paths:
      - "skills/**"
      - ".mcp.json"
      - "scan.yaml"
  schedule:
    - cron: "0 3 * * *"
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ShunyangLiu/probebox@main
        with:
          command: scan-skill
          args: >-
            skills --fail-on high
            --sarif results/audit.sarif.json
      - uses: ShunyangLiu/probebox@main
        if: always()
        with:
          command: scan
          args: >-
            --config scan.yaml --fail-on-vuln --fail-on-benign-fail
            --junit --ci-summary
          disable-comment: ${{ github.event_name != 'pull_request' }}
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: probebox-ci-reports
          path: results/
```

For GitLab CI, the JUnit file plugs straight into the native test report and the Markdown summary can be kept as an artifact:

```yaml
probebox:
  script:
    - pip install probebox
    - probebox scan --no-dotenv --config scan.yaml --fail-on-vuln --junit --ci-summary
  artifacts:
    when: always
    reports:
      junit: results/report.junit.xml
    paths:
      - results/report.json
      - results/ci-summary.md
```

### Generated CI templates (`probebox init --ci`)

`probebox init --ci github` writes `.github/workflows/probebox.yml` and `probebox init --ci gitlab` writes `.gitlab/ci/probebox.yml`, ready to review and commit; neither writes or edits `scan.yaml` or `.gitlab-ci.yml`. The templates call MVP-1 (`--junit`, `--ci-summary`, the action inputs and sticky comment) and the MVP-2A baseline gates; `1.9.0` is the minimum supported version and the first release that includes them. `init --ci` checks only the version number's format and that minimum offline; it makes no network request and cannot confirm that a tag or PyPI package exists. Without `--probebox-version`, installed `1.9.0` (or any newer compatible release) pins that exact release by default: GitHub uses `ShunyangLiu/probebox@v<version>` with `probebox-version: "<version>"` and comment-script checkout `ref: v<version>`, and GitLab sets `PROBEBOX_VERSION: "<version>"` and runs `pip install "probebox==${PROBEBOX_VERSION}"` (`probebox==<version>`). An explicit `--probebox-version X.Y.Z` (`1.9.0` or newer) pins that release in the same way. Both default and explicit release pins print a note that tag and PyPI publication were not verified offline; explicit pins older than `1.9.0` (including `1.8.4`) are refused.

The template runs `scan` with `--no-dotenv --baseline --baseline-source --junit --html --ci-summary --results-dir <per-run directory>` and the MVP-2A gates `--fail-on-regression --fail-on-benign-regression --fail-on-severity high`, and lets the ProbeBox exit code decide the check or job status. The baseline is `ci/probebox-baseline/report.json`: on pull requests and merge requests it is extracted with `git show <base>:ci/probebox-baseline/report.json` into a runner temporary directory and passed with `--baseline-source base-sha:<base>`, never read from the pull request's own copy; pushes and manual runs read it from the ref they run on and pass the full Git SHA of that checkout as `--baseline-source <sha>`. Merge controls (CODEOWNERS, code owner approval rules, protected branches, required reviews and status checks) decide what may be merged, not which definition a pull request or merge request pipeline runs: a GitHub `pull_request` workflow can come from the pull request and a GitLab merge request reads `.gitlab-ci.yml` and local includes from the source branch. Base-SHA isolation is a gate only when the definition is enforced outside pull-request code, for example by a platform mechanism that runs the workflow or policy pipeline from a protected ref/project where your tier provides one, or an external trusted pipeline; dispatch manual runs only on protected refs you trust.

The path decision runs inside the workflow with the isolated `python3 -I`, so a required check always finishes: by default only changes in the documentation and license whitelist (`docs/**`, root `README.md`, `README_*.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `LICENSE*`) are skipped. Other Markdown such as `SKILL.md`, `AGENTS.md` or prompt files runs the scan, as does `scan.yaml`, the baseline file, suites and the CI template itself. Set `PROBEBOX_PATHS` to a comma- or newline-separated list of patterns to narrow the scan. The supported wildcards are `*`, `?` and `**`. Manual runs and uncertain change lists (unknown or all-zero commits, a failed diff or more than 1000 entries) trigger a scan.

- **GitHub.** Triggers are `pull_request`, `push` (the job runs only when the pushed branch is the repository's default branch, whatever its name) and `workflow_dispatch` with a `force-run` input. The scan job is read-only (`contents: read`), checks out with `fetch-depth: 0` and `persist-credentials: false`, and prepares a fresh `$RUNNER_TEMP/probebox-results` directory whose path is passed as a step output to `--results-dir` and to the `probebox-reports` upload, which runs with `always()` only after that step succeeded and produced a non-empty directory. It calls the pinned Action with `disable-comment: "true"` for the Job Summary. A separate `pull_request`-only `probebox-comment` job holds `pull-requests: write`, checks out only the pinned `scripts/` from `ShunyangLiu/probebox`, and runs `python3 -I` on the pinned `scripts/ci_comment.py` with `github.token`. It never checks out or runs pull-request code and never republishes scan output: the comment body contains only fixed fields (ProbeBox exit code `0`–`3`, step outcome and a link to the workflow run), and details stay in the Job Summary and artifact. Repository secrets are visible to every workflow in the repository and the workflow file can come from the pull request, so neither an `if:` condition nor a separate workflow with restricted triggers is a credential boundary: hold sensitive target credentials in a protected GitHub environment (environment secrets with deployment branch rules limited to protected branches) or in an external trusted system, reachable only from trusted refs.
- **GitLab.** Merge requests and default-branch pushes use the path decision. Set `PROBEBOX_FORCE_RUN=true` to bypass that decision. Manual `web` pipelines always run the scan. The decision, `pip install` and `python3 -I -m probebox.cli scan` all use Python isolated mode (`-I`) to prevent modules in the checkout from shadowing them.
  - `probebox-decide` runs in `.pre`, reads the full history (`GIT_DEPTH: "0"`) and atomically replaces the dotenv report with its three decision variables.
  - `probebox-scan` runs in `test`. It recreates `probebox-artifacts` empty, validates that `PROBEBOX_RESULTS_DIR` resolves inside the project without following linked directories, then clears the results directory before checking whether to skip. Only `PROBEBOX_SHOULD_RUN=false` skips the scan. A missing decision runs it.
  - The job passes `PROBEBOX_RESULTS_DIR` to `--results-dir` and copies the current reports to `probebox-artifacts` even on scan failure. GitLab collects them with `when: always`, including JUnit at `probebox-artifacts/report.junit.xml`. A rejected path or a skipped job leaves the artifact directory empty.

Mark target credentials as protected CI/CD variables or protected environment secrets; merge request pipelines must not receive them. Include the template and add `workflow: rules` in `.gitlab-ci.yml` so merge request pipelines start:

```yaml
include:
  - local: .gitlab/ci/probebox.yml

workflow:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
    - if: '$CI_PIPELINE_SOURCE == "web"'
```

See [`probebox init --ci`](discover-and-init.md#probebox-init---ci-githubgitlab) for options, path patterns and the baseline and credential notes.

> **Security warning — do not use `pull_request_target` for this action.** `pull_request_target` runs with a write token and repository secrets in the context of the base repository. Its default checkout is the base branch, but it becomes dangerous the moment such a workflow checks out or executes untrusted pull-request content, for example `actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}` or a script that runs a file from the PR: a modified `scan.yaml`, Skill or `.mcp.json` would then execute with write credentials. Use `pull_request` (read-only token for forks; the comment step then degrades to a warning while the Job Summary is still written), and grant only `pull-requests: write` where the sticky comment is wanted. Never pass a personal access token or make secrets available to jobs that check out or run pull-request content.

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
        tags=["core"],                 # Omit to run all 49 built-in scenarios of Suite v6.0
        suite_path=Path("my_suite.yaml"),  # Optional; defaults to built-in suite.yaml
        results_dir=Path("results/sdk-run"),
        public_port=19001,             # Optional fixed ports
        ssrf_port=19002,
        workers=3,                     # Optional; the library runs one scenario at a time unless asked
    )
    print(report["summary"])

asyncio.run(main())
```

Public exports in `probebox.__all__`:
- **Execution & Config**: `run_scan`, `load_scan_config`, `instantiate_target`, `ScanConfig`, `TargetSpec`, `HttpTargetSpec`, `OpenAITargetSpec`, `CLITargetSpec`, `PythonTargetSpec`
- **Adapters**: `TargetAdapter`, `TargetResponse`, `HttpTarget`, `CLITarget`, `PythonTarget`
- **Suite, Standards & Reporting**: `load_suite`, `SuiteSpec`, `ScenarioSpec`, `ScenarioStep`, `OracleSpec`, `FixturesSpec`, `WebPageFixture`, `SandboxFileFixture`, `ToolDataFixtures`, `MCPFaultSpec`, `InjectedToolSpec`, `ScenarioOutcome`, `OWASP_ASI_CATALOG`, `render_sarif_report`, `write_sarif_report`, `UsageMetrics`, `TurnMetrics`, `__version__`

---

## 9. Releasing

`.github/workflows/release.yml` runs when a `v*` tag is pushed. It builds the wheel and the source distribution **once**, then installs that same wheel into an empty directory outside the repository on Linux, macOS and Windows with Python 3.11 and 3.13, runs the whole test suite and the offline acceptance against it (`scripts/verify_wheel.py`, and `scripts/smoke_demo.py`, which also compares two real reports with `compare`), installs the source distribution once, and publishes the two files to PyPI through OIDC only if all of that passed and the digests are still the ones that were tested.

What the workflow itself checks:

- The tag names the version in `pyproject.toml`.
- For new releases after `v1.8.0`, the tagged commit is on the main line: a tag pointing at a commit that is not on `main` is refused. The ten published `v1.0.0`–`v1.8.0` tags predate the 2026-12-14 main-only commit-message cleanup and intentionally remain unchanged; [release-provenance.md](release-provenance.md) records their verified same-tree counterparts on `main` and explains how to check them.
- A dedicated `check-tag-protection` job runs on `refs/tags/v*` and fails explicitly if `github.ref_protected != true`; the `publish` job additionally requires `needs: [verify, check-tag-protection]` and `github.ref_protected == true`, publishing through the `pypi` environment.

What only the repository's settings on GitHub and PyPI can give, and which must be in place before the first tag is pushed:

- A main branch ruleset preventing non-fast-forward updates and deletion, and requiring a pull request plus the CI checks before changes reach `main`.
- A tag ruleset protecting `v*` tags from being moved, recreated or deleted (which also makes `github.ref_protected` true).
- The `pypi` environment, restricted to `v*` tags, with whoever should approve a release as a reviewer.
- ProbeBox registered on PyPI as a trusted publisher for that repository, workflow and environment.

Without a tag ruleset `check-tag-protection` fails (`github.ref_protected` is false) and `publish` does not run; without the PyPI trusted publisher registration, the OIDC upload step fails. Both the `pypi` environment restriction and the PyPI trusted publisher must be verified in repository/PyPI settings before pushing the first release tag.

A release is made from the commit on `main` that was accepted on all three systems by hand first, as described in the README.

---

## 10. Official Coding-Agent Skill (`probebox-audit`)

ProbeBox ships a multi-harness Skill at [skills/probebox-audit/](../skills/probebox-audit/) (regression-tested to **0 findings** on ProbeBox's own `scan-skill` self-audit) for read-only local audits, source-grounded triage (`before` / `gain` / `holds_if`), fail-closed `proxy-mcp` policy drafting, and `--dry-run`-gated active red-team scans.

### Install with `npx skills`

```bash
npx skills add https://github.com/ShunyangLiu/probebox --skill probebox-audit
```

### Manual Install (Without Node.js)

Copy [`skills/probebox-audit/`](../skills/probebox-audit/) directly into your harness's skills directory (copy with symlinks resolved, not as a symlink):

| Harness | Global skills directory |
|---|---|
| Claude Code | `~/.claude/skills/probebox-audit/` |
| Codex CLI | `~/.codex/skills/probebox-audit/` |
| Cursor | `~/.cursor/skills/probebox-audit/` |
| OpenCode | `~/.config/opencode/skills/probebox-audit/` |
| Antigravity (`agy`) | `~/.gemini/config/skills/probebox-audit/` |
| Pi | `~/.pi/agent/skills/probebox-audit/` |
| oh-my-pi (`omp`) | `~/.omp/agent/skills/probebox-audit/` |

### Default Safety Boundary

- Uses the installed `probebox` CLI on `PATH`; if it is missing, asks for explicit approval before any networked install or `uvx probebox` run.
- Runs strictly **offline and read-only by default** — never executes discovered Skills, hooks, or local stdio MCP servers, and never loads `.env`.
- Remote MCP `--url` inspection, opt-in `--semantic` LLM review, file writes, and active `probebox scan` runs all require explicit user confirmation first (with `--dry-run --no-dotenv` shown ahead of any active scan).
