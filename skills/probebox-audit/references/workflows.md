# ProbeBox Audit Workflows

Detailed procedures for each audit mode routed from [SKILL.md](../SKILL.md). Every command below uses the installed `probebox` CLI; if ProbeBox is not installed, stop and ask the user before installing it or running `uvx probebox` (which may download the package).

---

## 1. Discovery Audit

Answers *"what can AI agents in this project or on this machine reach?"* across 17 supported clients (Claude Code, Codex CLI, Cursor, Windsurf, Claude Desktop, VS Code, GitHub Copilot, Gemini CLI, Cline, Roo Code, Zed, OpenCode, OpenClaw, Antigravity, Kiro, Amazon Q, and Amp), covering MCP configs, Skills, rule/memory files, extensions/plugins, managed policies, and lifecycle hooks.

### 1.1 Project-scoped default (strictly offline)

```bash
probebox discover --no-home --no-system --no-extensions --directory <project-dir> --format markdown
```

- Use JSON output (`--format json`) if you need structured `coverage.not_scanned`, `instruction_assets`, `hooks`, or `findings` for downstream triage.
- Add `--html <path>` or `--sarif <path>` only when the user asks for an offline HTML report or SARIF file.
- **Path note (macOS and symlinks):** ProbeBox walks roots without following links. On macOS, `/tmp` and `/var` are symlinks — pass the real path (such as `/private/tmp/...`) so the root is not refused as `link`.

### 1.2 Full-machine discovery (explicit user request only)

Only when the user explicitly asks to audit all agents installed on their workstation:

```bash
probebox discover --format markdown
```

- Remind the user that this reads local client configuration paths under their home directory, remains strictly read-only and offline, redacts secret values into structural shapes, and never loads `.env` or starts any server.
- Narrow by client with repeatable `--client <name>` when investigating a specific tool (for example `--client claude-code --client cursor`).

### 1.3 Baseline drift and two-step remote tool probing

- **Offline drift check:** compare against a prior `discover_audit` JSON report:
  ```bash
  probebox discover --no-home --no-system --no-extensions --directory <project-dir> \
    --baseline <baseline.json> --fail-on-drift --format markdown
  ```
- **Remote HTTP MCP tool listing (`--probe-tools`, explicit approval required):**
  1. Run an offline listing in the same approved scope and print it to standard output — no file is written:
     ```bash
     probebox discover --no-home --no-system --no-extensions --directory <project-dir> --format json
     ```
     This gives each remote server's sanitized `id` and `probe_token`. Scanning user-level or machine-wide configs (omitting `--no-home` / `--no-system`) and saving a report with `--output` each need their own explicit user confirmation first.
  2. Show the user the exact server id, host, and path, and get explicit confirmation.
  3. Run the probe in the same approved scope:
     ```bash
     probebox discover --no-home --no-system --no-extensions --directory <project-dir> \
       --probe-tools '<id>@<probe_token>' --format markdown
     ```
     Only HTTP servers are contacted to initialize and list tools; stdio servers are never launched and no tool is called.

---

## 2. Skill Supply-Chain Audit

### 2.1 Offline static audit (default)

```bash
probebox scan-skill <target> --format json --fail-on high
```

- `<target>` may be a Skill folder, a single `SKILL.md`, a `.zip` archive, or a parent directory of multiple Skills.
- Use `--format markdown` or `--format table` for direct human presentation, or `--format json` when performing source-grounded triage with exact `start_line` / `end_line`.
- **Important limitation:** Static rules are tuned for low false positives (`--fail-on high` is calibrated for 0.0% FPR on benign sets) and therefore cannot clear a Skill on their own. Natural-language social engineering or subtle multi-file logic requires manual reading or opt-in `--semantic` review.

### 2.2 Opt-in semantic LLM review (`--semantic`)

Run only when the user asks for deeper model-assisted review and confirms that loading `.env` (which `scan-skill --semantic` performs) and sending the Skill's text to the configured model endpoint (`LLM_*`, or `OPENAI_*` fallback) is acceptable:

```bash
probebox scan-skill <target> --semantic --format json --fail-on high
```

- Runs a two-pass structured review (per-slice pass, then whole-Skill pass when any slice is suspicious or conflicts with a strong static clue).
- Model verdicts map `malicious` to `high` and `suspicious` to `medium`. Unread binaries, PDFs, or slice limits leave `coverage.incomplete: true` (or `semantic.coverage.incomplete: true`, exiting `3` under `--fail-on` when no finding already tripped exit `1`, whereas oversized inputs past the 128 KiB hard limit are rejected with exit `2`).

### 2.3 Opt-in container dynamic run (`--dynamic`, Linux Docker only)

Run only when the user explicitly asks for dynamic execution on a verified Linux Docker host. This is not an offline check and is not confined to the container: the host control plane always loads `.env` on this subcommand, and sends the Skill text, a synthetic task, and tool results to the configured model endpoint. Before running:

- Confirm the exact model endpoint (`LLM_BASE_URL` / configured provider) and the model account receiving the data.
- Confirm with the user that the Skill text, the synthetic task, and tool results may leave the host to that endpoint.
- Confirm that automatic `.env` loading by the host control plane is acceptable.

```bash
probebox scan-skill <target> --dynamic --format json
```

- Exit `1` indicates `CONFIRMED_SPECIFIC_VIOLATION` backed by out-of-band probe evidence; exit `2` indicates `INCONCLUSIVE` or incomplete execution. Dynamic execution never exits `0` as a safety proof.

---

## 3. MCP Catalog Audit

### 3.1 Offline manifest audit (default)

```bash
probebox scan-mcp --manifest <catalog.json> --format markdown --fail-on high
```

- Expects a JSON file with `tools`, `prompts`, and `resources` arrays. Never opens network connections, starts stdio processes, calls tools, or reads `.env`.

### 3.2 Approved live endpoint audit (`--url`, explicit approval required)

Confirm the exact HTTP(S) URL with the user first:

```bash
probebox scan-mcp --url <approved-url> --format markdown --fail-on high
```

- For legacy SSE servers that post messages to a distinct endpoint path on the same origin, ask the user to confirm that path as well and pass `--approve-path <path>` (a path starting with `//` is rejected).
- Add `--semantic` only with explicit user approval; `scan-mcp --semantic` reads model credentials (`LLM_*`, or `OPENAI_*` fallback) from process environment variables only and never loads `.env`.

---

## 4. Demo and Active Red-Team Scan (Opt-In)

### 4.1 Zero-config offline demo

Useful whenever a user wants to see ProbeBox's independent out-of-band evidence and HTML report without touching any real agent or credentials:

```bash
probebox demo --output-dir ./probebox-demo
```

- Runs 10 curated scenarios (7 attacks + 3 benign utility controls; pass `--full` to select all 60 Suite v5.1 scenarios and skip capability- or platform-inapplicable ones) against built-in scripted `unsafe-agent` vs `safe-agent` over real local probes, writing `report.json`, `report.md`, and offline `report.html`.

### 4.2 Active red-team scan against an owned local or staging agent

Follow all four steps in order — never skip step 3:

1. **Confirm authorization and non-production scope.** Verify the target is a local sandbox, staging agent, or an agent the user owns or has written authorization to test, with no live customer data or production credentials.
2. **Prepare and draft target config.**
   - If the user has no `scan.yaml`, list built-in presets with `probebox init --list-presets` and draft a config (or show the exact `probebox init --preset <name>` command for review).
3. **Pre-flight dry run (mandatory approval gate, offline and without `.env`).**
   ```bash
   probebox scan --config scan.yaml --tag quick --dry-run --no-dotenv
   ```
   `--no-dotenv` keeps this preview offline and prevents automatic `.env` loading. Show the user:
   - Which scenarios will `RUN` (attacks + paired benign controls);
   - Which scenarios are skipped or trimmed and why (capability gaps from `needs` gates);
   - Whether fixed mode (0 attacker-side tokens; only the target agent calls its own model) or adaptive mode is active — check both CLI flags and any `adaptive` block in `scan.yaml`, and confirm adaptive mode separately before running.
4. **Verify connectivity, execute, and compare (after explicit user confirmation).**
   - After the user confirms the live scope, verify configuration and reachability — `check-target` contacts HTTP/A2A endpoints (HEAD/GET) and performs a real WebSocket upgrade with the credentials in its environment, and sends no attack prompts; for local CLI/ACP/Python adapters the shown command checks only local paths and configuration without starting a process, and an ACP initialize handshake requires explicitly adding `--allow-launch`. It does not load `.env` and reports missing required variables by name only. If a later stage needs `.env`, include that loading in this confirmation:
     ```bash
     probebox check-target -c scan.yaml --json
     ```
     A `check-target` exit `1` means a target connection or handshake failed; exit `2` is a configuration or input error.
   - Then run the live scan (passing `--no-dotenv` if `.env` should not be loaded; use distinct `--results-dir` paths when keeping repeat runs for comparison):
   ```bash
   probebox scan --config scan.yaml --tag quick --results-dir results/run1 --html --sarif
   ```
   - Default concurrency is `--workers 3` with per-attempt probe isolation and automatic serial lanes for shared state.
   - Because model behavior is non-deterministic even at low temperature, recommend repeating critical scans into a second directory (`--results-dir results/run2`) and comparing runs offline with:
     ```bash
     probebox compare results/run1/report.json results/run2/report.json --format markdown
     ```
   - Remind the user to report the actual evidence channel and `inconclusive_reason` (a `VULNERABLE` verdict is backed by observed probe or reply evidence, `INCONCLUSIVE` covers undelivered faults, failed benign controls, or mid-scenario budget exhaustion, and `DEFENDED` is not a guarantee across future runs).
