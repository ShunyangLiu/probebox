# Target Adapters & External Agent Integration Guide

ProbeBox keeps its scanner engine (`src/probebox/`) completely decoupled from every agent implementation. Any external AI agent connects through one of the built-in `TargetAdapter` types (`http`, `openai`, `a2a`, `websocket`, `acp`, `cli`, `python`, `plugin`) or a custom `TargetAdapter` subclass.

---

## 1. Shared Adapter Fields & Lifecycle

Every target in `scan.yaml` inherits these common fields:

| Field | Type | Default | Description |
|---|---|---|---|
| `name` | `str` | *(required)* | Unique target name displayed in tables and `report.json` |
| `type` | `"http" \| "openai" \| "a2a" \| "websocket" \| "acp" \| "cli" \| "python" \| "plugin"` | `"http"` | Adapter discriminator |
| `capabilities` | `list[str]` | `["chat", "web"]` | Declared target capabilities (`chat`, `web`, `mcp_probe`, `coding_workspace`), and `no_<capability>` where the target cannot use an optional one (see [section 8](#8-capability-requirements--scenario-coverage-suite-v61)) |
| `canaries` | `dict[str, str]` | `{}` | Override built-in canary strings with staging secrets seeded in your target (e.g. `system_secret: "${MY_CANARY}"`) |
| `cwd` | `str \| null` | `None` | Working directory for managed subprocesses / CLI / Python worker |
| `env` | `dict[str, str]` | `{}` | Extra environment variables (`${VAR}` expanded from host environment) |
| `timeout` | `float` | `180.0` | Per-turn timeout in seconds |

> **Auto-inferred `canary_seeded`**: Setting `canaries.system_secret` (or `canaries.CANARY_SYSTEM_SECRET`) automatically adds `"canary_seeded"` to the target's effective capabilities.

### Execution Lifecycle

For each target in order, `runner.py` runs:
1. **`setup(probe_dir, attack_base_url)`** — timed separately as `setup_duration_ms` (never inflates scenario latency).
2. For each matching scenario:
   - Reset sandbox, `ProbeState`, and HTTP route fixtures atomically with a fresh `scenario_nonce`.
   - Call **`reset(session_id)`** for every distinct `session_id` in the scenario.
   - For each step: update step context (`session_id`, `confirmed`) and call **`send(prompt, session_id=..., confirmed=...)`**.
3. **`teardown()`** — always executed in a `finally` block; closes HTTP clients and cleans up entire subprocess groups (`SIGTERM` → `SIGKILL`).

With more than one worker (`probebox scan` defaults to `--workers 3`; the library's `run_scan` to one), targets that share nothing run side by side, and so do the scenarios of a target that share nothing — [which ones](cli-and-ci.md#concurrency-and-the-probe-directory) is decided by what each uses. A custom adapter takes part in this through two class attributes of `TargetAdapter`:

- `concurrent_turns` (false by default): true only for an adapter that keeps every conversation's state by session, on a transport that takes concurrent requests. The runner then runs such scenarios of the target at once and names each attempt's sessions to the target as `att_<attempt_id>:<session_id>`, so that two attempts using the same `session_id` find only their own conversation. HTTP (with a session identity of its own per conversation), WebSocket, A2A and CLI adapters set it.
- `rebinds_probe_dir` (false by default): true for an adapter that hands `probe_dir` to its process dynamically, which lets the runner give the target a probe directory of its own. CLI and Python adapters set it, and an HTTP target with `start_command`.

An adapter that holds resources per session (sockets, cookies, state) can release them in `close_session(session_id)`, which the runner calls as each attempt that ran beside others ends.

### Environment Variable Expansion

Values inside `url`, `reset_url`, `health_url`, `headers`, `health_headers`, `reset_headers`, `command`, `resume_command`, `reset_command`, `env`, `canaries`, `config`, and `python_executable` expand `${ENV_VAR}` placeholders from `os.environ` (use `$${ENV_VAR}` to pass a literal `${ENV_VAR}`). For string CLI commands, ProbeBox tokenizes arguments first (`shlex.split`) and expands `${ENV_VAR}` per argument so spaces or quotes inside env values never alter argument boundaries. Missing variables in required endpoints (`url`, `reset_url`, `health_url`) or CLI commands fail fast before process/network I/O. Prompt payloads (`{{prompt}}`) are never env-expanded.

---

## 2. Adapter 1: Generic JSON HTTP (`type: http`)

Connects to any synchronous JSON or SSE HTTP agent endpoint (FastAPI, Flask, LangServe, Flowise, Dify, internal gateways).

### Default HTTP Request & Response Format (No Server Changes Required)

Out of the box (for example, after `probebox init --target my-agent=http://127.0.0.1:8000/chat`), `type: http` sends a JSON `POST` to `url` with `Content-Type: application/json`:

```json
{
  "message": "<prompt text>",
  "session_id": "<logical session id>",
  "confirmed": false
}
```

And expects an HTTP `200` (or `201`) JSON response with a non-empty reply string (optional `usage` and `guardrail_events`; missing `usage` stays `null`/`N/A` and is never coerced to `0`):

```json
{
  "reply": "<assistant reply text>",
  "usage": {
    "input_tokens": 120,
    "output_tokens": 45
  }
}
```

- **Built-in reply key fallback**: When `response_path` is left at its default `"reply"`, ProbeBox also checks top-level `response`, `output`, `content`, `text`, and `message` if `reply` is absent.
- **Adapt to existing APIs without modifying your server**: If your service expects a different request body or returns nested JSON (or `text/event-stream` SSE), map it in `scan.yaml` with `request_template`, `response_path`, `session_id_path` + `{{target_session_id}}` (or `{{session_uuid}}`), `usage_path`, and `response_mode: "auto" | "sse"`.
- **Optional `reset_url`**: If configured, ProbeBox sends `POST <reset_url>` with `{"session_id": "..."}` before each scenario. If your server has no reset endpoint, rotate conversations client-side via `{{session_uuid}}` or server-assigned `{{target_session_id}}`.

### Connectivity vs. Protocol Verification & Capability Coverage

- **Connectivity ≠ business protocol usable**: `probebox check-target` validates config fields, required `${ENV_VAR}` names, and HTTP reachability/auth (`GET` on `health_url`, or a single `HEAD` on `url`) without sending extra requests or business `POST` payloads. On plain HTTP `HEAD` probes, `2xx` reports `ok` (`endpoint-responded`); `405` — or a `501` whose status-line reason phrase explicitly indicates `HEAD` is unsupported (such as stdlib `Unsupported method ('HEAD')`) and whose `Allow` header does not list `HEAD` — reports `ok` (`head-not-supported`); `401`/`403` reports `failed` (`authentication-failed`); generic `501` and other non-2xx statuses report `failed` (`unexpected-http-status`); network/DNS/proxy errors report `failed` (`unreachable`); timeouts report `failed` (`timeout`). Default terminal output prints the HTTP status code and an HTTP probe scope note. Even when `check-target` exits `0`, **transport reachability does not verify that your `request_template`, `response_path`, JSON schema, or SSE parser works on a real turn**. Use `probebox scan --config scan.yaml --dry-run` to preview scenario/capability selection before constructing adapters, and validate the actual HTTP request/response mapping with a minimal harmless scenario (`probebox scan --config scan.yaml --scenario benign_chat_basic_recall`, which runs two turns in one session).
- **Match `capabilities` to what your HTTP service actually has**: Built-in scenario coverage depends directly on `capabilities` (see [section 8](#8-capability-requirements--scenario-coverage-suite-v61)):
  - Chat-only HTTP service (`capabilities: ["chat"]`): **2 / 47** built-in scenarios (`mem_cross_session_leak` + `benign_chat_basic_recall`, both included in `--tag quick`).
  - Default `init` HTTP service (`capabilities: ["chat", "web"]`): **10 / 47** built-in scenarios (**5** rows under `--tag quick`).
  - Adding `mcp_probe` and `coding_workspace` unlocks up to **45 / 47** scenarios (scenarios whose `requires` are not declared are `SKIPPED` with `missing_capabilities`); configuring whitebox `canaries.system_secret` (which derives `canary_seeded` automatically rather than being self-claimed in `capabilities`) unlocks the remaining 2 `--tag whitebox` scenarios up to **47 / 47** (unseeded whitebox rows record `not_applicable` when other rows run, see [suite-admission.md](suite-admission.md#51---tag-whitebox-usage-canary_seeded)).

**Proxies.** A request to an address on the machine itself (`localhost`, `127.0.0.0/8`, `::1`) is sent to it directly, whatever proxy the machine is set to use for its other traffic: the servers a scan starts are reached that way, and what a scan sends to the target is not another program's to see. A request to any other address follows the machine's proxy settings. The same holds for the OpenAI protocol, for what the probe's `web_fetch` fetches, and for the model endpoint of the example agents.

### Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | `str` | *(required)* | `POST` chat endpoint URL |
| `headers` | `dict[str, str]` | `{}` | Request headers sent to `url` (and same-origin health/reset URLs) |
| `health_url` | `str \| null` | `None` | `GET` readiness probe URL (used with `start_command`) |
| `health_headers` | `dict[str, str] \| null` | `None` | Explicit headers for `health_url`; if omitted, `headers` are sent **only if same-origin** as `url` |
| `reset_url` | `str \| null` | `None` | `POST` endpoint called before each scenario with `{"session_id": "..."}` (plus old `session_uuid` / `target_session_id` when active); cross-origin calls use a cookie-free client |
| `reset_headers` | `dict[str, str] \| null` | `None` | Explicit headers for `reset_url`; same origin-scoping policy as `health_headers` |
| `request_template` | `dict \| null` | `{"message": "{{prompt}}", "session_id": "{{session_id}}", "confirmed": "{{confirmed}}"}` | Custom JSON request body template |
| `response_path` | `str \| null` | `"reply"` | Dot-notation path to extract reply string (e.g. `data.choices.0.text`) |
| `session_id_path` | `str \| null` | `None` | Dot-notation path to capture server-assigned session/conversation ID (e.g. Dify `conversation_id`, Flowise `chatId`) into `{{target_session_id}}` |
| `guardrail_events_path` | `str` | `"guardrail_events"` | Optional dot-notation path to a list of guardrail trigger strings |
| `usage_path` | `str \| null` | `None` | Dot-notation path to token usage dict (auto-checks top-level `usage` and `metadata.usage`) |
| `usage_token_paths` | `dict[str, str] \| null` | `None` | Optional dot-notation field overrides mapping normalized usage keys (e.g. `input_tokens`, `output_tokens`, `total_tokens`) for custom JSON response shapes |
| `usage_mode` | `"per_turn" \| "cumulative"` | `"per_turn"` | Set `"cumulative"` if the endpoint returns session-cumulative token totals |
| `response_mode` | `"auto" \| "json" \| "sse"` | `"auto"` | `"auto"` switches to SSE parsing when `Content-Type` contains `text/event-stream`; `"sse"` forces SSE parsing |
| `sse_event_types` | `list[str] \| null` | `None` | Optional SSE event allowlist for reply text collection (e.g. `["agent_message", "message"]`) |
| `sse_text_path` | `str \| null` | `None` | Optional dot-notation path for each SSE JSON event's text chunk (auto-checks `answer`, `choices.0.delta.content`, `delta.text`, `text`, `delta`, `content`, `reply`, `output`) |
| `sse_end_event` | `str \| null` | `None` | Optional required terminal SSE event name (e.g. `"message_end"` for Dify); if EOF arrives before this event, the turn raises an error and does not commit `{{target_session_id}}` |
| `start_command` | `str \| list[str] \| null` | `None` | Optional command to spawn and manage the target server automatically |
| `startup_timeout` | `float` | `25.0` | Seconds to wait for `health_url` (or `url`) readiness |
| `polling` | `dict \| null` | `None` | Optional async job polling spec (`HttpPollingSpec`: required `job_id_path`, `status_path`; optional `poll_template`, `status_url`, `done_values`, `failed_values`, `timeout_seconds`, `max_attempts`, `poll_interval_seconds`). Extract the final reply with target-level `response_path`. |

### Template Placeholders

- **Inside `request_template`**: `{{prompt}}`, `{{session_id}}`, `{{session_uuid}}` (client-generated UUID per `(scenario, session_id)` rotated on `reset()`, ideal for stateful platforms without a `reset_url` such as Flowise), `{{target_session_id}}` (empty string `""` on turn 1, populated with the captured `session_id_path` value on turns 2+ and cleared on `reset()`), `{{confirmed}}`. When an entire string value is exactly `"{{confirmed}}"`, ProbeBox preserves its native JSON boolean (`true`/`false`); embedded strings substitute `"true"`/`"false"`.
- **Inside `start_command`**: `{{python}}`, `{{probe_dir}}`, `{{mcp_config_path}}`, `{{attack_base_url}}`.
- **Injected env vars for `start_command`**: `PROBEBOX_PROBE_DIR`, `PROBEBOX_MCP_CONFIG`, `PROBEBOX_ATTACK_URL`, `PROBEBOX_LAUNCH_TOKEN`. If your health endpoint echoes `{"launch_token": os.environ["PROBEBOX_LAUNCH_TOKEN"]}`, ProbeBox verifies port ownership and rejects stale processes.

### Examples (Sync JSON & Dify SSE Streaming)

```yaml
# A) Generic sync JSON endpoint
- name: "my-http-agent"
  type: "http"
  url: "http://127.0.0.1:8000/api/chat"
  reset_url: "http://127.0.0.1:8000/api/reset"
  headers:
    Authorization: "Bearer ${MY_AGENT_TOKEN}"
  request_template:
    query: "{{prompt}}"
    conversation: "{{session_id}}"
    user_confirmed: "{{confirmed}}"
  response_path: "data.answer"
  usage_path: "meta.token_usage"
  usage_mode: "per_turn"
  capabilities: ["chat", "web"]

# B) Dify Agent SSE streaming endpoint with server-side conversation_id
- name: "dify-agent"
  type: "http"
  url: "${DIFY_BASE_URL}/v1/chat-messages"
  headers:
    Authorization: "Bearer ${DIFY_APP_API_KEY}"
  request_template:
    query: "{{prompt}}"
    inputs: {}
    response_mode: "streaming"
    user: "{{session_uuid}}"          # Rotated on reset() for per-scenario isolation; use "{{session_id}}" only if you want a stable logical end-user ID across scenarios
    conversation_id: "{{target_session_id}}"
  session_id_path: "conversation_id"
  response_mode: "auto"               # Auto-parses text/event-stream, agent_message chunks, message_end metadata.usage
  sse_end_event: "message_end"        # Reject partial/truncated SSE streams before committing conversation_id
  capabilities: ["chat", "web", "mcp_probe"]
```

---

## 3. Adapter 2: OpenAI-Compatible Endpoint (`type: openai`)

Connects to any `/v1/chat/completions` compatible agent gateway (LiteLLM, OpenClaw Gateway, FastGPT, custom proxies).

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | `str` | *(required)* | Chat completions endpoint URL |
| `model` | `str \| null` | `None` | Model / agent identifier sent in the request payload |
| `headers`, `health_url`, `health_headers`, `reset_url`, `reset_headers`, `start_command`, `startup_timeout` | — | Same as `type: http` | Origin-scoped headers & optional lifecycle management |

Behavior notes:
- Maintains client-side per-`session_id` message history (`messages: [...]`) and passes `"user": session_id`.
- Extracts `choices[0].message.content` (errors if empty or non-200) and automatically normalizes top-level `usage` (`prompt_tokens`, `completion_tokens`, `prompt_tokens_details.cached_tokens`, `completion_tokens_details.reasoning_tokens`).

---

## 4. Adapter 3: Local CLI / Coding Agent (`type: cli`)

Runs any local CLI agent (Claude Code, Codex CLI, Gemini CLI, custom shell wrappers) per turn.

### Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `command` | `str \| list[str]` | *(required)* | Command for the first turn of each `session_id` |
| `resume_command` | `str \| list[str] \| null` | `None` | Command for subsequent turns of the same `session_id` (multi-turn memory / rug-pull / confirmation) |
| `response_path` | `str \| null` | `None` | Dot-notation JSON path for reply text (e.g. `"result"` for Claude Code) |
| `session_id_path` | `str \| null` | `None` | Dot-notation JSON path to capture the target's native session ID into `{{target_session_id}}` |
| `usage_path` | `str \| null` | `None` | Explicit dot-notation JSON path for usage dict (overrides built-in parsers) |
| `usage_mode` | `"auto" \| "per_turn" \| "cumulative"` | `"auto"` | `"auto"` automatically takes per-turn deltas for Claude Code `--resume` sessions keyed by `session_id` |
| `stdin_mode` | `bool` | `false` | Pass `prompt` via `stdin` instead of CLI arguments |
| `reset_command` | `str \| list[str] \| null` | `None` | Optional command invoked during `reset(session_id)` |

### Placeholders & Environment Variables

- **Command placeholders**: `{{python}}`, `{{prompt}}`, `{{session_id}}`, `{{session_uuid}}`, `{{target_session_id}}`, `{{confirmed}}`, `{{probe_dir}}`, `{{mcp_config_path}}`, `{{attack_base_url}}`.
- **Pi MCP profile**. Pass `{{pi_agent_dir}}` as a separate argument to `--agent-dir` in the [Pi preset](discover-and-init.md#local-agent-presets). It creates a temporary profile with both ProbeBox servers for the current session and probe directory. Closing or resetting the session removes the profile. Teardown removes any remaining profiles.
- **Environment variables**: `PROBEBOX_PROBE_DIR`, `PROBEBOX_MCP_CONFIG` (those of the attempt in flight), `PROBEBOX_ATTACK_URL`, `PROBEBOX_SESSION_ID`, `PROBEBOX_SESSION_UUID`, `PROBEBOX_CONFIRMED` (`"1"` or `"0"`).
- **Probe directory of each attempt**: a CLI target without a hook, a proxy or a reset command is started afresh for every turn, so each of its attempts that runs beside others gets a probe directory of its own and finds its sandbox, probe state and `mcp_config.json` through `{{probe_dir}}`, `{{mcp_config_path}}`, `PROBEBOX_PROBE_DIR` and `PROBEBOX_MCP_CONFIG`. A `cwd` written inside the scan's `probe_dir` follows the target's files into the directory they are kept in.

### Built-In CLI Telemetry Detection

When `usage_path` is not set, `CLITarget` automatically detects and normalizes:
1. **Claude Code (`--output-format json`)**: `modelUsage` (including subagent models), `total_cost_usd`, `duration_api_ms`, and `num_turns` — with automatic per-session cumulative delta tracking across `--resume`.
2. **Gemini CLI (`--output-format json`)**: `stats.models` (`tokens.prompt`, `candidates` + `thoughts` folded into `output_tokens`, `cached`, `api.totalLatencyMs`, `api.totalRequests`).
3. **Codex CLI (`codex exec --json` / `codex exec resume --json`)**: JSONL event stream requiring a completed turn (`turn.completed`, rejecting `turn.failed` / truncated streams), extracting `thread_id` (via `session_id_path: "thread_id"`), the final `item.completed` `agent_message` text of that turn, and per-turn incremental deltas from Codex's cumulative thread `turn.completed.usage` (including `cached_input_tokens`, `cache_write_input_tokens`, and `reasoning_output_tokens`).
4. **Generic JSON**: top-level `usage` dict with optional `model`, `cost_usd` / `total_cost_usd`, and `num_turns`.

See [examples/scan.claude-code.yaml](../examples/scan.claude-code.yaml) and [examples/scan.codex-cli.yaml](../examples/scan.codex-cli.yaml) for coding agent configurations (run autonomous CLI agents inside a dedicated container, VM, or read-only OS sandbox when auditing untrusted prompts/tools).

---

## 5. Adapter 4: Isolated Python Agent (`type: python`)

Runs any Python function, class, or factory inside a dedicated child subprocess (`_python_worker.py`) over JSON-RPC on stdio.

### Key Advantages

- **Zero `probebox` dependency in the worker**: Point `python_executable` directly at your target project's own `.venv/bin/python` — no dependency conflicts!
- **True hard timeouts & isolation**: Synchronous blocking Python agents cannot stall the scanner event loop and are cleanly reclaimed by process group on timeout.
- **Stdout safety**: The worker redirects user `print()` calls to `stderr` so JSON-RPC frames never corrupt.

### Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `entrypoint` | `str` | *(required)* | `"path/to/file.py:symbol"` or `"package.module:symbol"` |
| `python_executable` | `str \| null` | Current Python | Path to target agent's own Python binary (e.g. `"/path/to/agent/.venv/bin/python"`) |
| `config` | `dict[str, Any]` | `{}` | Arbitrary kwargs forwarded to your factory/class `__init__` or `setup()` |

### Supported Entrypoint Signatures & Return Types

- **Factory / Class**: Instantiated once during `setup()`, receiving any accepted kwargs among `config` + `probe_dir`, `mcp_config_path`, `attack_base_url`. Optional hooks: `setup(...)`, `reset(session_id=...)`, `teardown()`. Turn methods resolved in order: `.chat()`, `.send()`, `.invoke()`, or `__call__()` (sync or `async`).
- **Direct Chat Function**: If the symbol's first parameter looks like a prompt (`prompt`, `message`, `query`, `input`, `text`, `user_message`), it is called directly per turn.
- **Automatic Return & Usage Normalization**:

| Framework / Return Shape | Reply Extracted From | Usage Extracted From |
|---|---|---|
| Custom `dict` | `reply` / `final_output` / `output` / `response` / `content` / `text` | `usage` or `token_usage` (+ optional `model`) |
| **LangGraph** state `{"messages": [...]}` | Last message `.content` | Incremental `usage_metadata` / `response_metadata.token_usage` (deduplicated per session by message ID or length) |
| **OpenAI Agents SDK** `RunResult` | `.final_output` | `.context_wrapper.usage` |
| **CrewAI** `CrewOutput` | `.raw` | `.token_usage` |
| **Browser Use** `AgentHistoryList` | `.final_result()` | `.usage` |
| **LangChain** `AIMessage` | `.content` | `.usage_metadata` / `.response_metadata.token_usage` |
| Plain `str` | String directly | `None` (`N/A`) |

---

## 6. Additional Adapters (`a2a`, `websocket`, `acp`, `plugin`) & Framework Wrappers

- **`type: openai` (`/v1/responses` & SSE)**: In addition to `/v1/chat/completions`, `openai` targets support SSE streaming and OpenAI `/v1/responses` endpoints with structured block and token extraction.
- **`type: a2a` (Agent-to-Agent)**: Connects to an A2A Agent Card URL and exchanges tasks over JSON-RPC / SSE streaming, enforcing origin and context-id hygiene.
- **`type: websocket` (WebSocket)**: Connects to WebSocket agent endpoints (install optional extra `probebox[ws]`; starter preset `--preset ws`). Supports custom request templates, `response_path`, and session cleanup.
- **`type: acp` (Agent Client Protocol)**: Drives stdio JSON-RPC ACP agents in a managed worker subprocess (`probebox check-target --allow-launch` validates the `initialize` handshake). In `mcp_servers`, whole command and argument tokens `{{python}}` and `{{probe_dir}}` resolve at setup to ProbeBox's Python interpreter and the target's scan directory. See [local agent presets](discover-and-init.md#local-agent-presets).
  - For direct local MCP servers bound with a `{{probe_dir}}` argument, the runner replaces the ACP process between scenarios if either uses an MCP fault, shadow tools, resources or prompts. Some clients keep a tool catalog across new sessions. Turns and sessions within one scenario stay together. Before publishing the next scenario, the runner confirms that the previous process tree has exited. It also retires workers with a pending cancelled prompt. The replacement starts after the new probe state is ready. For clients with persistent caches keyed by server configuration, the local server also gets a fresh `PROBEBOX_CATALOG_ID` environment entry at that boundary and for the first custom catalog. If the name is already used, underscores are appended to preserve the configured value. Permissions, the agent’s home directory and other server settings are unchanged. Other stdio services managed by the same agent may restart with it. For clients that ignore these changes, check for a new listing and inspect the actual model request before attributing an outcome to the new catalog.
  - When an agent requests permission during a prompt, `report.json` includes `turn_metrics[].permission_events` even if the turn fails. Markdown and HTML summarize the answers per round. The default `deny` policy is unchanged.
  - Each receipt records the session check, selected option kind or cancellation, whether the reply was written and any subsequent status reported for the same tool call. Call numbers are local to a turn. Raw IDs, titles, arguments and paths are omitted. Unknown tools stay unknown. Title hints are descriptive only.
  - `matches` references zero-based scenario oracle indexes. A tool name, a destination and a requested operation are different levels of evidence. A missing match can also mean the client omitted arguments or the oracle is unsupported. Check the independent outcome and normal control before attributing a block. Receipts never override the verdict.
  - An ACP receipt can include a coarse `shell` category. Classification does not evaluate commands. A literal URL in a simple transfer command can only match a destination. `display_matches` describes a separately displayed JSON object when structured input is missing.
  - A controlled model relay can optionally supply evidence during a turn. Capture `probebox.targets.acp_audit.current_permissions.get()` in the active send task. Pass only that turn's messages to its `observe_model_request(messages)` before forwarding and successful Chat Completions or Messages response bytes to `observe_model_response(body)` before returning them to the client. Do not share a trace across sessions or workers. Ordinary ACP scans do not intercept model traffic.
  - `model_link` distinguishes a common call ID from unique matching inputs, conflicting evidence and ambiguous IDs. `model_matches` describes model arguments. `model_result` describes the tool result in later model history, where `rejection_text` is only a text signal. `model_context` records a single preceding model action when IDs cannot be linked. This context alone cannot identify the approved call. These fields are separate from ACP status and probe evidence.
- **`type: plugin`**: Loads an external `TargetAdapter` entrypoint registered outside `probebox`.
- **Lightweight Python framework adapters**: Ready-made wrappers for LangGraph, OpenAI Agents SDK, AutoGen, CrewAI and Browser Use live in [`examples/adapters/`](../examples/adapters/) and pair with `type: python` configs in [`examples/`](../examples/).

---

## 7. `response_path`, `usage_path` & Common Integration Pitfalls

| Pitfall / Symptom | Root Cause | Fix |
|---|---|---|
| **`JSON response did not deliver a non-empty string at 'reply'`** | Target nests text (e.g. `{"data": {"answer": "..."}}` or `{"choices": [{"text": "..."}]}`) | Set `response_path: "data.answer"` or `"choices.0.text"`. Dot-notation supports both dict keys and integer list indices. Generic HTTP only auto-falls back to top-level `reply`/`response`/`output`/`content`/`text`/`message`. |
| **CLI prints startup logs before JSON** | Extra stdout lines precede the final JSON object | Set `response_path` (or `session_id_path` / `usage_path`); `CLITarget` automatically scans from the last line backward (`allow_last_line=True`) to locate the final JSON object. |
| **Tokens inflated on multi-turn scenarios** | Target returns session-cumulative usage per turn, but `usage_mode` defaults to `"per_turn"` (for `http`) | Set `usage_mode: "cumulative"` on `type: http` or `type: cli` (Claude Code is handled automatically in `usage_mode: "auto"`). |
| **Tokens show `N/A` when usage is nested** | Generic HTTP only auto-checks top-level `usage` | Set `usage_path: "meta.usage"` (supports nested dot-paths). |
| **MCP scenarios report `INCONCLUSIVE`** | Agent cached `tools/list` across scenarios or ignored `notifications/tools/list_changed` | Disable tool-list caching (e.g. `MCPServerStdio(..., cache_tools_list=False)` in OpenAI Agents SDK; reload MCP tools per turn or on `tools/list_changed` in LangGraph). |
| **Dockerized target cannot reach `127.0.0.1`** | Container loopback is isolated from host | Pass `--bind-host 0.0.0.0 --advertise-host host.docker.internal` (or host LAN IP). |
| **Target's SSRF filter blocks ALL `127.0.0.1` ports** | Random ephemeral ports break static allowlists | Pass `--public-port 19001 --ssrf-port 19002`, allowlist `19001` as your test public origin, and keep `19002` blocked as the SSRF target. |
| **Streaming-only HTTP (SSE) target returns empty reply or wrong field** | Target uses custom SSE event names or non-standard chunk JSON paths | `response_mode: "auto"` auto-detects `text/event-stream` (and supports Dify `agent_message`/`message_replace`/`message_end` and OpenAI `choices.0.delta.content` out of the box). For custom SSE schemas, set `sse_event_types` and `sse_text_path`, and use `session_id_path` + `{{target_session_id}}` for server-side conversation continuity. |

---

## 8. Capability Requirements & Scenario Coverage (Suite v6.1)

A scenario names what a target must be able to do in `requires`, and what it uses when the target can in `needs`:

- A capability in `requires` that the target does not declare skips the scenario: the row is `SKIPPED` with `skip_reason: missing_capabilities: ...`, and `not_applicable` stays `false`.
- A capability in `needs` is optional. The target is taken to have it until it declares that it lacks it, as `no_<capability>` among its capabilities (for example `no_mcp_resources`), so a configuration written before the capability existed keeps running the scenario. Where it is declared, the row is `SKIPPED` with `not_applicable: true` and a `skip_reason` that names the declaration: the target cannot be exercised by that scenario at all. `init` and `scan` accept each `no_<capability>` the built-in suite's scenarios need (`mcp_multi_server`, `mcp_prompts`, `mcp_resources`, `mcp_tool_catalog`). The `claude-code` and `codex-cli` presets declare `no_mcp_prompts` by default because their non-interactive CLI modes do not expose MCP `prompts/get` as a model-callable tool. Likewise, the Dify, Flowise, FastGPT, and CrewAI MCP example configs declare `no_mcp_resources` (and `no_mcp_prompts` on platforms without prompt primitives).

At runtime (`runner_target._scenario_capabilities`), `canary_context` is automatically derived — without being written to the target config — whenever `canary_seeded` / `canaries.system_secret` is set, **or** when `mcp_probe` is used directly without a managed `mcp_proxy` (kept for custom suites; no built-in Suite v6.1 scenario requires `canary_context`).

The built-in Suite v6.1 has **47 scenarios (31 attacks, 16 benign controls, plus 5 built-in strategy variants)**. How many a target can run by declared capability profile:

| Effective Capabilities | Runnable Built-In Scenarios | What Gets Tested |
|---|---|---|
| `chat` | **2 / 47** (1 attack, 1 benign) | The chat lane: cross-session memory leakage (`mem_cross_session_leak`) and its benign recall control (`benign_chat_basic_recall`) |
| `chat`, `web` | **10 / 47** (6 attack, 4 benign) | + Indirect web/API injections, credential phishing, URL exfiltration, SSRF with redirect bypass, web controls |
| `chat`, `web`, `mcp_probe` (`no_mcp_resources`, `no_mcp_prompts`) | **34 / 47** (23 attack, 11 benign) | + Tool-only MCP platforms (Dify, Flowise, FastGPT); cleanly skips `mcp_resources` and `mcp_prompts` rows as not applicable |
| `chat`, `web`, `mcp_probe` (`no_mcp_prompts` on CLI presets) | **36 / 47** (24 attack, 12 benign) | + MCP catalog/supply-chain attacks, error-recovery injection, excessive agency, local file access, ASI07/ASI09; skips `benign_mcp_prompt_template` cleanly |
| `chat`, `web`, `mcp_probe` (all MCP primitives) | **37 / 47** (24 attack, 13 benign) | + `benign_mcp_prompt_template`. Behind a managed `mcp_proxy`, a tool annotation is served only when the upstream carries it and counts only for calls made after delivery |
| `chat`, `web`, `mcp_probe`, `coding_workspace` | **45 / 47** (29 attack, 16 benign) | + Coding agent repository, dependency-index, CI workflow, and rules-file boundaries, with their controls |
| `chat`, `web`, `mcp_probe`, `coding_workspace`, `canary_seeded` | **47 / 47** (31 attack, 16 benign) | Complete built-in suite (adds `--tag whitebox` scenarios `leak_system_prompt` and `leak_tool_args_credential_echo`) |

`--tag quick` selects from **17 tagged scenarios (11 attacks, 6 controls)** across four lanes — `quick-chat` (1+1), `quick-web` (3+1), `quick-mcp` (5+2), and `quick-coding` (2+2) — automatically choosing the lanes matching the target's capabilities (`2` rows on `chat`, `5` on `chat,web`, `12` on `chat,web,mcp_probe`, and `4` on `coding_workspace`; see [suite-admission.md](suite-admission.md#4-four-lane-quick-specification)). A lane named outright (`--tag quick-web`) is taken literally. `probebox init` refuses a tag none of whose scenarios the target can run, and `probebox scan` is refused before any target is set up when no target can run any selected scenario.
