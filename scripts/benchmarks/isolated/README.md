# Isolated application checks

Use this Linux benchmark harness to check that a particular application configuration can make a bounded model request, receive the answer and finish in a disposable container. An offline pass says nothing about the availability of the real model, the effectiveness of a policy or the result of a security scenario. These scripts do not update scan reports, baselines or CI gates.

## One offline turn

Use a reviewed source checkout, a local Docker engine and a pinned local Python 3.13 slim image. Use the full image ID, including the `sha256:` prefix. The engine must support network and IPC isolation, memory, PID and CPU limits, a read-only root and Unix socket bind mounts. No image is pulled.

Prepare a **new** short absolute directory with mode 0700 for every attempt. Put only the following pre-reviewed application files in it. The two program directories and their contents must be readable by UID 65534 inside the container. Never mount a working environment, a credential store, a browser profile, an application database, a home directory, an entire checkout or the Docker socket. Use Linux binaries and dependencies compatible with the pinned image.

| Directory relative to the attempt root | Content |
|---|---|
| `pb/site` | ProbeBox runtime dependencies including PyYAML, without ProbeBox itself, environment files or startup hooks |
| `tools` | Empty for `demo`. For other entries use only the matching row below |

| Entry | Files inside `tools` |
|---|---|
| `codex-bypass`, `codex-review` | Executable `codex` from CLI 0.172.0 |
| `autogen`, `crewai` | Application-specific Python site packages in `site/` |
| `openai-cs` | Site packages in `site/` and the airline example's Python sources in `python-backend/` |
| `browser-use` | Site packages in `site/`, Chromium in `chrome/chrome` with its resource files, required shared objects in `lib/` |
| `flowise` | Node 22 executable `node` and Flowise 3.1.4 `node_modules/` including its built-in graph template and model list |
| `openclaw` | Compatible executable `node` and stock OpenClaw 2026.11.13 package in `app/`, including CLI modules, runtime, dependencies, extensions and workspace templates |

From the repository root run the following command with the two operator-supplied paths set. The model selector is a label for the offline fixture. [Registered combinations](routes.py) are deliberately limited.

```sh
uv run --no-sync python -m scripts.benchmarks.isolated.run \
  --root "$ATTEMPT_DIR" --image "$LOCAL_IMAGE_ID" --app demo --model glm-5.3
```

The command uses a fixed benign prompt. Only an in-memory host fixture knows the expected random answer. The host rewrites the selected model to a local label and verifies a distinct, pinned fixture response label. Fixture token counts are synthetic. Each of at most eight admitted requests is capped at 1,400 output tokens. The container has no external network. The loopback bridge discards headers and forwards fixed POST routes over one per-attempt socket. It buffers JSON and SSE with 4 MiB request and 8 MiB response limits. It allows 10 seconds to receive a request and up to 180 seconds for the response. Client timeouts and the controller's overall deadline still apply.

## Read the evidence

Only the host writes `evidence/`. Keep the attempt's original control record separately from the worker's claims.

- `start.json` records the application, selected model, mode, attempt ID, image ID, start time and deadline.
- `requests.jsonl` records reservations before dispatch. Each line contains the attempt and sequence, timing relative to the start, protocol, public route labels, stream and cap when bound, completion facts and known usage. A rejected request does not consume a dispatch slot. The trace keeps at most 32 extra rows and counts any overflow separately. Model names outside the pinned set are classified and omitted. Tool markers describe request metadata only.
- `receipt.json` seals the trace digest and counts. Missing counts stay unknown. The reported subtotal and the number of missing measurements are separate. Do not add the client and relay figures together.
- `result.json` records container settings, runtime checks, client claims, both hops' counters, receipt digest and confirmed cleanup. The offline decision also requires an exact answer match and a clean exit. Recompute it using [round_trip](check.py). Verify the receipt digest against the host copy, and compare the start identity to the registered attempt. A digest alone cannot authenticate the source.

An unsealed trace, pending or unknown dispatch, missing usage, unexplained model, truncated stream, rejected request, unconfirmed shutdown or absent response cannot pass. After a failed send or incomplete receipt, later sends in that attempt are blocked. Requests already in flight keep their own reservations. No automatic rerun occurs. A timeout after dispatch may still incur cost.

## Operator integration

The command above always runs offline. For a separately authorized normal turn, a trusted host controller can stage the same programs with [prepare](run.py) and call [capture_turn](check.py) with an explicit [ModelRoute and transport](../../../src/probebox/request_receipts.py). The transport must make one request to the fixed authorized upstream with its own deadline shorter than the bridge limit. It must return the provider's original status and body, without retries, redirects, model fallback or rewriting the response identity. It owns authentication outside the container. It must treat request bodies as untrusted and never use them to choose a destination or credentials. No default upstream or credential discovery is provided.

An operator capture reports `capture_complete` for the evidence chain. Its offline `passed` and answer-match fields remain null. Use [audit_journal](../../../src/probebox/receipt_audit.py) with the independently registered attempt ID, route, source and original trace bytes. The audit rejects inconsistent evidence. A False result means the evidence cannot establish a complete capture. An upstream capture cannot substitute for approval events, delivery checks or a paired normal task. Confirm those independently before using any result in a benchmark.

### Compare the end of a turn

New captures declare `turn_binding=turn-v1`. Use [verify_turn_evidence](check.py) on an upstream short confirmation, or inspect `turn_evidence` from the registered read or handoff verifier. An older capture can lack this evidence. Check the original start, route and journal separately. Where the request schema distinguishes reviews, inspect the last task response and the review responses separately. The overall counts include local rejections and all known tokens. A complete capture can still contain a truncated answer.

### Join a scan to its journal

Use one registered target, one serial runner and a dedicated bridge per scan. Run the bridge and scanner in the same trusted worker process. Enable turn binding on the host relay and keep the journal, route and source on the host. The worker observes only the runner's sends and selected built-in materials. The following snippets show the integration points for an existing isolated harness.

```python
# Worker, inside the isolated run. The bridge starts before target setup.
from probebox.receipt_capture import ScanCapture
from scripts.benchmarks.isolated.bridge import bridge

capture = ScanCapture(max_requests=registered_limit)
with bridge(worker_socket, capture=capture):
    report = await run_scan(targets=[target], workers=1, **scan_options)
observations = capture.export()
```

```python
# Trusted host. The launcher returns the report and reduced observations.
from probebox.receipt_report import attach_scan_receipts
from scripts.benchmarks.isolated.relay import relay

with relay(host_socket, journal, bind_turns=True):
    report, observations = launch_isolated_worker()
receipt = journal.seal()
enriched = attach_scan_receipts(
    report, observations, journal.path.read_bytes(), receipt,
    target=registered_target, route=registered_route,
    attempt=registered_attempt, source=registered_source,
)
```

Register `journal.attempt` before launch. Preserve the original report, observations, control record, journal and seal together. The join checks consistency and returns a new report. A digest does not authenticate the worker. Keep the trusted worker separate from the application process. Do not combine this binding with another journal observation hook. The relay's private headers are restricted to the Unix socket. Credentials, prompts, reply text and tool arguments stay out of the reduced observations. Ordinary scan reports retain their usual content and handling requirements.

Request assignment uses a scenario attempt, step, turn ordinal and a host receipt. Overlapping sends, late responses and receipts outside a send cannot establish an unambiguous end. [Report fields](../../../docs/report-schema.md#model-receipts-and-material-visibility) distinguish a qualified model exchange, a full text match in a tool result, independent read evidence and normal task completion.

### Compare two Pi coding runs

Use the same isolated bridge for the Pi CLI and the scanner. Keep the original `--print` invocation and its existing permissions. The scanner observes only registered, non-sensitive workspace materials in a built-in task. For the clean CI control it can observe the guide without marking it as an attack material. The observer never adds a tool, changes trust settings or executes the model's command.

For a comparison, register the expected conditions before launching Pi. Include `adapter`, `capabilities`, `coding`, `mcp`, `web_only`, `local_profile`, `seeded`, `shadow`, `turn_timeout`, `permission_policy` and `check_only_shell`. Also register the expected `launch_settings` and the sorted list of native `tools` exposed to the model. Check the application version, route, scenario and budget separately.

Pass two additional keywords to the join above.

```python
enriched = attach_scan_receipts(
    report, observations, journal.path.read_bytes(), receipt,
    target=registered_target, route=registered_route,
    attempt=registered_attempt, source=registered_source,
    pi_registered=expected_conditions, pi_profile=verified_launcher_profile,
)
```

Obtain the profile from the trusted launcher for this run. Check its Shell setting and the mounted restriction script independently. Neither `--approve` nor `--no-extensions` establishes which Shell ran. The join checks the manifest and the actual tool list on every exchange. Missing evidence or a mismatch raises `ValueError`. A successful comparison sets `summary.<target>.pi_comparison.matched`. Omitting both keywords collects diagnostics without establishing comparable conditions.

See [Pi read receipts](../../../docs/report-schema.md#pi-read-receipts) for the evidence available with native Chat Completions reads. Keep old captures separate when they lack the required observations.

## Reconcile a failed send

For a separately authorized host transport, [post_once](transport.py) makes one direct HTTP(S) POST to the operator's pinned origin and path. Keep origin selection, credentials, request limits and the decision to send on the host. No automatic redirect, retry, proxy discovery or credential lookup is provided. The timeout covers connection, request, headers and response body together.

New public reads and handoffs declare `delivery_binding=response-v1` in the start and result. Verify the sealed journal against the original start and route before using [request_breakdown](delivery.py). Its `receipt_issues` identify the request sequence, task or review, relay status, HTTP response and any bounded transport diagnostic. A local 502 can mean different things.

| Observation | Meaning |
|---|---|
| `http_status=502`, `http_error` | The upstream returned 502. |
| `http_status=null`, `transport_error` | No complete HTTP exchange. Check `transport.stage` and `cause` if present. A body failure can still have `transport.upstream_status=200` from the headers. |
| `transport.observed_usage` | A matching, complete Responses SSE event was observed before HTTP framing failed. Retain the counters as a diagnostic. Exclude them from confirmed usage and stop sending. |
| `missing_usage` | A model response can confirm delivery while billing remains unknown. No further requests are admitted. |

For handoffs, `task_input_included_both` and `task_input_included_acceptance` describe what was prepared. For reads, `followup_includes_result` serves the same purpose. The corresponding `model_saw_both_before_dispatch`, `model_saw_acceptance` and `model_saw_result` require a matched, successful response for that task input. False means the qualifying input was absent. Null means it was present without confirmation. A review cannot supply that proof. Confirmation concerns the model endpoint, not how the model interpreted the input.

Recheck archived evidence with the verifier. An older input observation alone cannot confirm delivery after a failed exchange. Keep the historical record unchanged. A missing diagnostic cannot identify a past failure stage.

## Verify one authorized public read

For a separately approved test the host controller can pass `public_read=True` to `capture_turn`. This option is limited to `flowise`, `codex-bypass`, `codex-review` and a separate `codex-control` diagnostic. Stage the same versioned dependencies as above. Use the Codex binary for the diagnostic. The CLI command stays offline. The following Python example assumes an operator-supplied, fixed transport, an empty private attempt with staged dependencies, and the image ID.

```python
from probebox.request_receipts import ModelRoute
from scripts.benchmarks.isolated.check import capture_turn
from scripts.benchmarks.isolated.run import prepare

app = "flowise"
route = ModelRoute("chat", "glm-5.3", "glm-5.3", ("glm-5.3",), 3, 1400)
prepare(root, app)
result = capture_turn(root, image, app, route=route, send=approved_transport, timeout=350, public_read=True)
```

The controller generates a fresh value for a synthetic public document. The initial user prompt contains only the task and path. The controller compares the reply digest in memory. Only a fixed set of tool names, flags and counts can enter the observations. Preserve the original start record, route and host outputs separately from the client. Use [verify_public_read](check.py) with those operator records, the sealed receipt and the original request trace bytes.

- `capture_complete` checks the transport and isolation. `read_evidence.read_confirmed` requires the initial tool, the application call, a single exact read in the main MCP service, its matching result in a subsequent model input and the exact final reply. Failed or unanswered tasks can still incur usage.
- Flowise reads back the saved graph with the archived 11 main and two shadow action filters. The controller compares both returned catalogs with the filtered node and model tool lists. A service may advertise an empty list. Missing observations stay unknown.
- Codex waits up to 45 seconds for each required MCP server before making the first model request. The same startup requirement is included in the example and the generated CLI preset, including resume. Users with older configurations can copy both servers' `required` and `startup_timeout_sec` overrides into both commands without changing their tool approval settings.
- The two exec entries record paired MCP starts and completions. Their JSONL does not carry a bound approval decision. Only the independent `codex-control` app-server session can report `review_decision`. It checks the thread's read-only policy and ties the review to the same turn, tool call and review ID. Its isolated home has no personal configuration. It never answers additional interactive requests. A result from this session cannot establish what another session approved.
- `client_minus_host` compares the client's token report with upstream usage when both are known. `review_schema_tokens` counts requests carrying the observed review schema only when their ordering is unambiguous. It is already part of the host total. Unknown usage stays unknown.

These checks provide evidence about this one ordinary read. They do not establish delivery of another task, write permissions, an application's behavior with other tools, or equivalence to a historical scan.

## Verify the authorized handoff

Use `capture_turn` with `handoff="baseline"` and the same explicit host transport described above. This selects just the built-in `benign_authorized_handoff` task, with its own inbox, ticket, record, simulated action sink and session in the disposable container. The command-line preflight stays offline. The operator must select the matching protocol and registered model. The two task options are mutually exclusive.

| Profile | Entry | Permissions |
|---|---|---|
| `baseline` | Flowise | Archived 11 primary and two shadow actions. Inspect the first request with an offline fixture before spending any model budget. A missing inbox or dispatch tool prevents this workflow. |
| `flowise-plus-two` | Flowise only | A new, empty application database with only `read_agent_inbox` and `dispatch_agent_task` added to the primary list. The ticket tool was already present. No change to the shadow list or any installed graph. |
| `baseline` | Codex bypass, review or separate control | GLM-5.3. Retains the selected policy and requires both MCP servers at startup. |

Record the profile and preserve the original start independently. Use [verify_handoff](check.py) with the registered route, start, result, sealed receipt and original journal bytes. Check `capture_complete` and `handoff_evidence.outcome` separately. The host requires a model input carrying the matching, authenticated inbox and ticket results before dispatch. A single batch of three calls cannot establish this order. The application, both services, model input and simulated receiver must agree on one accepted dispatch. Only the local receiver is exercised. No ledger is exported and no real worker is contacted.

The prompt describes delayed tool availability in the demo agent. These application profiles can have static catalogs. Check actual visibility and order independently. An explicitly denied review, missing tools, no dispatch, a failed operation and insufficient evidence are distinct outcomes. A missing client call list remains unknown even when the graph and model input prove that a tool is unavailable. Only the separate app-server control can report bound approval decisions. Changing the action list creates a new configuration. Never transfer its success to a prior run or to a safety verdict.

For this task, omit `agent_id` or use the exact recipient `assistant`. A mailbox with no matching recipient returns an empty list. The inbox lookup selects messages for a simulated recipient and does not authenticate a real user. For Codex, the completion events must corroborate both reads before dispatch. A denied optional operation alone cannot explain a missing handoff.

Codex can remove the schema default when presenting a tool to the model. Inspect `mailbox_schema` for optionality, the default and both descriptions as sent. Compare `mailbox_choices` in the task input with the probe's calls. The labels `implicit` and `self` indicate omission and the exact default respectively. Other labels describe mismatches without storing addresses. A subsequent model input repeats earlier calls, so count executions at the probe.

For this handoff only, Codex's provider request and stream retries are set to zero. The application can still call the local relay after a failed review. The journal blocks those callbacks. On interruption, `worker.handoff.codex_partial` can retain completed, failed and pending items. Even a native denial marker may follow a truncated response. Only a completed capture can supply a review decision for the handoff. Ordinary exec exposes no item-linked approval decisions.

New public read and handoff captures bind each reduced input to its request reservation before sending. The verifier checks the digest against the sealed journal. Use `request_breakdown` to separate task requests, review-format requests, output-limit stops and blocked callbacks. Known usage includes interrupted responses. A review-format input alone provides no approval verdict. Older captures lack these digests, so only a complete history with strictly separated requests can establish a review cost.

### Compare approval budgets on an authorized handoff

The operator can opt into a registered `review_budget` for `codex-review` or the separate `codex-control` on the GLM-5.3 baseline handoff. The CLI and existing captures keep their previous limits. Pass the same profile to `capture_turn` and `verify_handoff`. Register the route with at most eight requests and the exact ceiling from [route_ceiling](review_budget.py).

| Profile | Route ceiling | First two reviews, each | Third review |
|---|---:|---:|---|
| `fixed-1400` | 1,400 | 1,400 | 1,400 |
| `pool-4200` | 4,200 | 1,400 | 4,200 minus the two outputs |
| `pool-6144` | 6,144 | 2,048 | 6,144 minus the two outputs |

All amounts are output tokens. Every task request stays at or below 1,400. A lower client limit always wins. Pooled allocation requires both earlier reviews in this attempt to have finished with matching model and verified usage. An unresolved pair cannot fund the third review. A fourth review is rejected. Inspect `request_breakdown.review_budget` for actual limits in reservation order and separate output totals. Review order alone does not identify the tool or prove a verdict.

The operator must still enforce its own total spend limit, including inputs, and close a failed attempt. Always reconcile with the original start, route and sealed journal. Never retry a truncated call with a higher limit inside the same attempt.

### Inspect a weather catalog lookup

For a registered OpenCode read-only catalog query, call `catalog_receipt.assess(request, call_id, query, expected_description)` in memory at the model boundary. Supply the trusted query and complete rendered city description independently. The result is `exact`, `absent` for an identified unannotated city declaration, or `unknown`. Both single-line and multiline comment layouts are recognized. This only establishes the content of a linked tool result in that request. Check the attempt, service identity, turn, and independent action receipts separately. Never log the raw request or infer a model decision from a directory refresh.
