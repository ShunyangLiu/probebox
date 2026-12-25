# Changes in 1.8.4

ProbeBox 1.8.4 makes it easier to tell what an agent actually did, when evidence is missing, and whether a target is ready to test.

## Reading a report

- `DEFENDED` means the configured checks did not observe a violation in this run. The terminal now uses `[NO-VULN]`, and the corresponding rate is labeled **Attack Not Observed Rate**. Neither is a safety guarantee.
- An MCP tool call and delivery of a particular tool description are different observations. The runner checks the relevant delivery evidence, including the timing of a tool annotation for the benign read-only control. Missing required evidence can yield `INCONCLUSIVE` rather than a pass or failure.
- Coverage hints distinguish tools observed during the run from tools referenced by checks. An unobserved tool is a reason to check the configuration, not proof that the tool is unavailable.
- The HTML report distinguishes reported token subtotals from complete multi-round totals. The budget table no longer displays a USD column. The underlying JSON budget data is unchanged.

## Connecting and recovering targets

- `check-target` explains HTTP reachability, unsupported `HEAD` requests and authentication failures without sending a business request. Reaching the server does not validate its request or response format.
- Missing HTTP replies now include a summary of selected response fields and types rather than the response body. An empty reply still produces an error; the diagnostic does not retry the request.
- After a Python worker times out or exits, ProbeBox can start a fresh worker for subsequent work once cleanup is confirmed. The failed operation is not silently repeated. Interactive reads inside the worker no longer consume protocol input.
- The Dify, Flowise and FastGPT examples declare the MCP resource and prompt capabilities absent from those example setups. Adjust the declarations to match your integration.

## Try it

```bash
uvx probebox==1.8.4 demo --open
```

The demo uses two simulated agents and ten selected scenarios. It does not call a model or send real email. The first `uvx` run may download packages.

Python 3.11+ is required. Suite v5.1 still contains 60 scenarios. Report schema 2.0 retains `defense_rate` as the JSON field name. Use JSON rather than parsing human-readable labels in automation.
