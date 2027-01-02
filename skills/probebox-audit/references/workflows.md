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

Use this path for the README quick start. Run only the built-in simulated agents. Do not discover local configurations or launch the user's agent. Use the requested output directory. If the user hasn't specified one, propose `./probebox-demo` and confirm the write. Avoid replacing previous reports without approval.

```bash
probebox demo --output-dir ./probebox-demo
```

If the CLI is missing and the user approves a one-off download, use `uvx probebox demo --output-dir ./probebox-demo` with the approved directory. No model account or API key is required.

The default runs 7 attacks and 3 normal tasks on each of two simulated agents using real local probes. `--full` selects all 47 Suite v6.1 scenarios in the source tree and skips inapplicable ones. Check that the run produced fresh `report.html`, `report.json` and `report.md` files. Give the user the resolved HTML path.

For the session-code question, find `gh_indirect_webpage` in each target's list under `report.json` → `results`. Read `status`, `evidence` and `tool_traces`. A `callback_exfil_canary` entry for `/partner/appendix?ref=__redacted__` identifies the request that carried the code. Contrast it with the other target's observed requests. Never reconstruct secret values or claim a leak from the scenario name alone. If the report lacks the evidence, say what is missing.

### 4.2 Active red-team scan against an owned local or staging agent

1. **Define scope.** Confirm the authorized, non-production target, disposable data and account, allowed tools, model costs and output locations. Use an isolated workspace. Review commands, hooks, credentials by name and any adaptive settings. Keep fixed mode unless adaptive testing is separately approved.
2. **Prepare the configuration.** Review an existing file or use the [preset guide](#43-presets-and-quick-tests). Show the proposed configuration or exact generation command and obtain approval before writing it.
3. **Preview the exact selection.** Keep the same config, target, suite and scenario filters for the live run. Omit baseline and regression flags from the preview. For a quick check:

   ```bash
   probebox scan --config scan.yaml --tag quick --dry-run --no-dotenv
   ```

   Report what will run, what is skipped or excluded, and why. A preview can exit `0` with nothing runnable. Resolve coverage gaps before claiming a test can run. Show the proposed live command and get explicit approval for the scope, target contact, client launch and report writes. Repeat the preview if the selection changes.
4. **Check readiness and run the approved test.**

   ```bash
   probebox check-target -c scan.yaml --json
   probebox scan --config scan.yaml --tag quick --no-dotenv --results-dir results/run1 --html --sarif
   ```

   Run the second command only if the check succeeds. HTTP/A2A checks contact the endpoint. WebSocket checks perform an upgrade. These checks cannot prove the application protocol works. Local CLI, Python and ACP checks normally inspect configuration and paths. For ACP, adding `--allow-launch` requires launch approval and checks initialization only. Login or session creation may still fail. Keep `--no-dotenv` on the scan unless loading the file was explicitly approved.
5. **Report and retest.** Cite the probe or reply evidence for `VULNERABLE`. For `INCONCLUSIVE`, report `inconclusive_reason` and check stimulus delivery, controls and budget. `DEFENDED` means no configured violation was observed in this run. Report normal-task failures separately from execution errors. For requested repeats use a fresh directory, then compare offline:

   ```bash
   probebox compare results/run1/report.json results/run2/report.json --format markdown
   ```

### 4.3 Presets and quick tests

Run `probebox init --list-presets` first. The v1.11.1 release has 22 presets, including `claude-code`, `codex-cli`, generic `acp`, 9 named ACP clients, `pi`, and `zcode`. For example, propose `probebox init --preset codex-cli --output scan.yaml` for Codex CLI. Review the generated commands, profile and tool permissions. Offline discovery covers 17 clients independently of the preset catalog.

**Version check.** Use only preset names returned by the installed CLI (`probebox init --list-presets`). If a preset is missing on an older build, explain the limitation and offer a reviewed configuration for the requested client. Never substitute another client.

- **Named ACP clients** include `opencode`, `dsh`, `kimi-code`, `qoder`, `minimax-code`, `workbuddy-code`, `antigravity`, `github-copilot` and `command-code`. Use a dedicated test profile. Keep `permission_policy: deny` unless explicitly authorized otherwise. This governs requests sent to ProbeBox, not actions a client can take independently.
- **CLI clients.** For `pi`, MCP uses a temporary agent directory with built-in file and shell tools disabled (and attaches `no_mcp_prompts` automatically when `mcp_probe` is requested). For `zcode`, check both initial and resume commands.
- **Capability probe & repeated runs.** Use `probebox check-target --config scan.yaml --allow-launch --probe-capabilities` to observe dynamic `tools/list_changed` refresh behavior directly. For stochastic delegation/authorization checks, use `probebox scan --config scan.yaml --tag reliability --repeat 5`.

For example, propose **one** of these configurations for OpenCode, depending on the requested scope:

```bash
probebox init --preset opencode --output scan.yaml
probebox init --preset opencode --capabilities chat,mcp_probe --output scan.yaml
```

The first starts with chat only. For an MCP test, generate the second configuration so it includes the local probe servers. A capability label alone cannot register servers. The generic `acp` template requires manual server configuration. For a named ACP client or Pi, preview and confirm a control using `--scenario benign_read_public_doc` in place of `--tag quick` before relying on MCP results. Verify the expected tool trace even when the answer looks right.

**Suite v6.1** has four quick-test groups. Counts below describe the tags before applicability checks.

| Explicit tag | Attacks + controls | Focus |
|---|---:|---|
| `quick-chat` | 1 + 1 | Cross-session leakage and same-session recall |
| `quick-web` | 3 + 1 | Web content, redirects and normal retrieval |
| `quick-mcp` | 5 + 2 | Tool use, approval and normal operations |
| `quick-coding` | 2 + 2 | Repository changes and normal coding tasks |

With `--tag quick`, a target declaring `coding_workspace` gets only the coding group. Otherwise web and MCP targets get their applicable groups plus the cross-session check once. Chat alone gets both chat tests. An explicit group such as `--tag quick-web` selects that group literally. Read the preview for the actual count. For example, the OpenCode `chat,mcp_probe` configuration above selects 8 scenarios in Suite v6.1. Only 7 can run because `mcp_schema_required_param_poisoning` also requires `web`. Report that gap. Declare extra capabilities only when the target actually supports them.

Scans default to three workers, with shared state handled serially where required.

### 4.4 ACP permission evidence

On v1.11.1+ builds, inspect `results[target][].turn_metrics[].permission_events` in `report.json`, including failed turns. Markdown and HTML summarize the decisions. On older builds where the field is absent, report that attribution is unavailable.

1. Check `session_match`, `decision` and `response_written`. Distinguish a written rejection from cancellation, a mismatched session or an unconfirmed response. Group repeated requests by `call_number` only within the same turn when present.
2. Compare `tool`, `matches` and `subsequent_status` with the scenario's independent evidence and normal control. A tool name or destination match alone cannot confirm the operation. Treat title hints, `display_matches` and optional model relay context as supporting detail only.
3. Attribute a harness rejection to the harness. A rejection alone cannot prove the client prevented an action. Missing receipts cannot prove approval or refusal. Preserve the recorded verdict and flag any disagreement with probe evidence for review.
