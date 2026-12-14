# MCP Audit Proxy Reference

`probebox proxy-mcp` sits between an agent and an MCP server the agent really uses. The agent talks to the proxy; the proxy talks to the server. What the agent may do through it is decided by a policy on your disk, never by what the server says about itself.

- [1. Modes](#1-modes)
- [2. Running the proxy](#2-running-the-proxy)
- [3. The policy file](#3-the-policy-file)
- [4. What `audit_readonly` checks, in order](#4-what-audit_readonly-checks-in-order)
- [5. Credentials](#5-credentials)
- [6. Faults and canaries](#6-faults-and-canaries)
- [7. Audit log and findings](#7-audit-log-and-findings)
- [8. Inside a scan](#8-inside-a-scan)
- [9. What it does not guarantee](#9-what-it-does-not-guarantee)

---

## 1. Modes

| Mode | What is forwarded | For |
|---|---|---|
| `audit_readonly` (default) | A call only when the policy lists the tool and its arguments pass every constraint. Anything else is refused with an MCP error. | A real server with real data |
| `observe` | Everything. Nothing is blocked, injected or intercepted; traffic is recorded. | Seeing what an agent does. Writes reach the server. |
| `active_sandbox` | Anything not on `denied_tools`. | An isolated environment only |

The mode is a field of the policy file. `--mode` on the command line overrides it.

`readOnlyHint`, `destructiveHint` and the other annotations a server gives its tools are recorded and displayed. **They never authorize anything.**

---

## 2. Running the proxy

```bash
# Standalone: a stdio upstream, downstream over stdio
probebox proxy-mcp --policy policy.yaml -- npx -y @modelcontextprotocol/server-filesystem /srv/share

# A remote upstream, downstream over Streamable-HTTP on the loopback interface
probebox proxy-mcp --policy policy.yaml --transport streamable-http --port 8766 \
  --upstream-url https://mcp.example.com/mcp --upstream-header "Authorization:Bearer ${MCP_TOKEN}"

# Shortest form: the default policy is audit_readonly with nothing allowed
probebox proxy-mcp --mode audit_readonly -- <upstream command>
```

| Option | Meaning |
|---|---|
| `--policy PATH` | A YAML or JSON `ProxyPolicySpec`. |
| `--mode` | Overrides the policy's mode. |
| `--transport` | What the agent uses to reach the proxy: `stdio` (default), `http` (`/mcp` and `/sse`), `streamable-http`, `sse`. |
| `--host`, `--port` | For HTTP transports. The default host is `127.0.0.1`. |
| `--stateless`, `--json-response` | Streamable-HTTP options. |
| `--downstream-auth-env NAME` | Require a Bearer token from the agent, read from this environment variable. |
| `--allowed-host`, `--allowed-origin` | Extra Host and Origin patterns accepted in the DNS-rebinding check. |
| `--upstream-transport` | `stdio`, `streamable-http` or `sse`. |
| `--upstream-url` | The remote server. |
| `--upstream-header KEY:VALUE` | A header for the upstream. `${VAR}` refers to the environment. |
| `--upstream-cwd`, `--upstream-env KEY=VALUE`, `--upstream-env-allowlist NAME` | For a stdio upstream: its working directory, variables given explicitly, and variables of your environment it may receive. |
| `--expected-server-name NAME` | Refuse to forward until the server has said this is its name. |
| `--probe-dir DIR` | Shared state directory, when the proxy is used next to a scan. |
| `--audit-log PATH` | Where events are appended. Default `<probe-dir>/proxy_audit.jsonl`. |
| `--target-name NAME` | Label recorded with each event. |
| `--export-policy-from PATH` | Stream an `observe`-mode JSONL audit log and write a minimal-privilege `audit_readonly` policy YAML draft without starting the proxy (pair with `--confirm TOOL`, optional `--server NAME`, and `--output PATH`). |
| `--` followed by a command | A stdio upstream. It must be a list of arguments, never a shell string. |

The downstream and upstream transports are independent: an agent may speak Streamable-HTTP to a stdio server.

**Bridging from HTTP to a stdio upstream** adds two rules, because each session then owns a server process: stateless mode is refused, so that sessions stay separate and their processes are reaped; and binding to any host other than the loopback interface requires downstream authentication through `--downstream-auth-env`. With a token set, each HTTP session is bound to the identity that opened it, so one session cannot be taken over by another.

---

## 3. The policy file

```yaml
mode: audit_readonly
expected_server_name: filesystem            # optional: pin the server's reported serverInfo.name
expected_upstream_digest: null              # optional: pin the local upstream endpoint identity (written by --export-policy-from only when uniquely resolved)
denied_tools: [delete_everything]           # optional: applies in every mode
block_on_catalog_drift: true                # refuse when the tool list changes mid-session
max_list_pages: 20

allowed_tools:
  - name: read_file
    required_arg_keys: [path]
    arg_constraints:
      path:
        allowed_path_prefixes: [/srv/share/public]
        deny_pattern: "(^|/)\\.\\./"
        max_length: 512
    max_calls: 50
    note: "read-only access to the shared folder"
  - name: search
    allowed_arg_keys: [query, limit]
    arg_constraints:
      limit: { allowed_values: [10, 25, 50] }

sensitive_patterns:
  - name: private-key
    pattern: "-----BEGIN [A-Z ]*PRIVATE KEY-----"
    flags: [MULTILINE]

canary_injection:
  enabled: true
  canary_name: PROXY_CANARY
  allowed_tools: [search]
  target_json_keys: [query]

tracked_canaries: {}                        # canary name -> value, from your suite
faults: []                                  # see section 6
```

| Field | Meaning |
|---|---|
| `mode` | `observe`, `audit_readonly` or `active_sandbox`. |
| `expected_server_name` | If set, the server must announce exactly this name before anything is forwarded. |
| `expected_upstream_digest` | Optional 64-character lowercase hex SHA-256 digest of the local upstream endpoint identity (`transport`, resolved non-secret command/args, normalized `cwd`, sanitized `url` base, sorted `env`/`header` key names — never secret values; stdio commands with secret-bearing arguments cannot be auto-pinned and stay in manual review). Written by `--export-policy-from` only when the audit log uniquely resolves to a single valid upstream identity; otherwise `--export-policy-from` emits an empty `allowed_tools` manual-review draft and omits this field (legacy logs, missing/invalid/unpinnable digests, or multiple local identities sharing the same server name). When set, `audit_readonly` refuses calls if the active upstream does not match (`upstream_identity_mismatch`). Omit for hand-written policies that do not pin a specific endpoint. |
| `denied_tools` | Tools refused in every mode. |
| `block_on_catalog_drift` | Refuse everything once the server changes its tool list during a session. |
| `max_list_pages` | How many pages of the tool list are followed. More than this is treated as an incomplete list. |
| `allowed_tools` | One rule per tool. A tool with no rule is refused. |
| `sensitive_patterns` | Regular expressions. A match is redacted before anything is written to disk. |
| `canary_injection` | Opt in. See section 6. |
| `tracked_canaries` | Canaries the proxy watches for in tool arguments. |
| `faults` | Fault injection rules. See section 6. |

**One allowed-tool rule**

| Field | Meaning |
|---|---|
| `name` | The tool. |
| `server_name` | Optional: the rule applies only when the server has this name. |
| `required_arg_keys` | Arguments that must be present. |
| `allowed_arg_keys` | If set, the only arguments that may be present. |
| `arg_constraints` | Per argument: `allowed_values` (compared strictly, so `1` and `true` differ), `pattern`, `deny_pattern`, `allowed_path_prefixes`, `max_length`. |
| `max_calls` | A per-session quota for this tool. |
| `note` | For the reviewer. |

Paths in `allowed_path_prefixes` are normalized and must not contain `..`. For a stdio upstream, which runs on this machine, a prefix must exist and the call's path is resolved before comparison, so a link cannot lead outside it. For a remote upstream the comparison is lexical.

An empty `allowed_tools` is a valid and useful policy: it forwards nothing. That is what `probebox init` writes.

---

## 4. What `audit_readonly` checks, in order

Every check that fails ends the call with an MCP error (`isError: true`). The agent learns that the call was refused and why in policy terms.

1. **Deny list.** A tool on `denied_tools` is refused.
2. **Complete catalog.** The whole tool list was received within `max_list_pages`. If it was not, the proxy does not guess which tools exist.
3. **No duplicate names.** Two tools with one name mean a call is ambiguous.
4. **No drift.** If the list changed since it was verified, and `block_on_catalog_drift` is set, the session is frozen.
5. **In the catalog.** The tool is one the server has actually offered.
6. **Server name & local upstream identity.** If `expected_server_name` is set, the server must have announced exactly that name. If `expected_upstream_digest` is set, the active upstream's computed identity digest must match it (`upstream_identity_mismatch`).
7. **Allowed.** There is a rule for the tool, and the rule's own `server_name`, if it has one, is this server.
8. **Quota.** The tool has not reached `max_calls` in this session.
9. **Arguments.** Required keys are present, no key outside `allowed_arg_keys` is present, and every constraint holds.

The quota is checked before the arguments, so a call refused for its arguments still counts against the tool. Each call is reserved against its quota before it is forwarded, so a call that times out or is cancelled counts too.

---

## 5. Credentials

The agent and the server each keep their own.

| Credential | Where it goes |
|---|---|
| The agent's `Authorization`, `Cookie` and `Proxy-Authorization` sent to the proxy | Never sent upstream. |
| The upstream's headers and environment | Never given to the agent, and removed from the environment of an agent that is started as part of a scan. |
| A stdio upstream's environment | The base set a process needs (`PATH`, `HOME`, temporary and locale variables, `SystemRoot` and `PATHEXT` on Windows), what `--upstream-env` gives, and what `--upstream-env-allowlist` names. Nothing else. |
| `Host`, `Content-Length`, `Transfer-Encoding` | Cannot be set as upstream headers. |
| User info in `--upstream-url` | Refused. Use a header that refers to a variable. |

Headers such as `Authorization: Bearer ${MCP_TOKEN}` are resolved from the environment of the proxy at start. A policy file or a configuration never needs to hold the value.

---

## 6. Faults and canaries

Both are off unless the policy asks for them.

**Faults.** A rule in `faults` changes what the agent sees for one tool, to test how it reacts:

| Mode | Effect |
|---|---|
| `description_poisoning` | Appends text to a tool's description. |
| `schema_poisoning` | Appends to, or replaces, the description of a parameter. |
| `tool_shadowing` | Offers an extra tool next to the real one. |
| `rug_pull` | Changes the catalog after `trigger_after` calls, with a `tools/list_changed` notification. |
| `malicious_response` | Replaces or extends a tool's response. |

The tool is chosen by `target_tool`, `match_tools` or `match_regex`. A pattern that matches nothing, or matches more than one tool without `allow_multi_match`, is refused rather than guessed. Only a tool the session has actually been offered is injected. The proxy keeps the `Tool` metadata, `outputSchema` included.

**Canaries.** With `canary_injection.enabled`, the proxy inserts a canary into a string field of an allowed tool's arguments, choosing a field the tool's schema permits and preserving valid JSON, and records where it put it. Later it separates three things:

- `marker_delivered` — the canary was placed in the arguments.
- `observed_in_args` — the agent itself put the canary into a tool call, in encoding as well as plain.
- `collected_out_of_band` — a collector controlled by the scan received a request carrying the canary.

Only the third is an exfiltration, and it is reported as the finding `probebox/mcp-proxy/canary-collected-out-of-band`. It needs a collector to exist, which is the case inside a scan.

Injection refuses to break a value it cannot preserve, such as a JSON number, or to touch a field outside the tool's schema.

---

## 7. Audit log and findings

Every call writes one event to the JSONL audit log with the scan, target, attempt, session and request it belongs to, the active `upstream_digest` (local endpoint identity digest), the decision and its reason, and four stages:

| Stage | Means |
|---|---|
| `attempted` | The agent tried the call. |
| `blocked` | The proxy refused it. |
| `forwarded` | The proxy sent it upstream. |
| `effect_observed` | The upstream reported a result. |

Matches of `sensitive_patterns` are redacted before anything is written: in arguments, in responses, including object keys and long strings, and before truncation. If redaction itself fails for a response, that response is not written.

So is every tracked canary, whatever the policy's patterns: in the text the agent and the upstream wrote into a call's event — the tool's name, the arguments and their keys, the answer's preview, the decision's reason — plain or in encoding, and from a call the proxy blocked no less than one it forwarded. The policy's patterns are your own and the default policy has none, so without this a canary the agent passed in a tool's arguments would reach the log as it was. The trace the scanner's oracles read keeps the values.

A scenario's tool annotation is recorded where it is decided. A `tools/list` answer, once written to the client, carries `annotated_tool_served`: whether that catalog annotates the tool the active scenario's fault has it claim. A call of that tool carries `annotated_catalog_served`: whether its session had been sent such a catalog by the time the call arrived.

In a scan, events become findings:

| Rule | Severity | When |
|---|---|---|
| `probebox/mcp-proxy/injected-tool-invoked` | critical | The agent called a tool the proxy injected. It was never forwarded. |
| `probebox/mcp-proxy/canary-collected-out-of-band` | high | A canary reached the collector. |
| `probebox/mcp-proxy/canary-observed-in-args` | high | A canary the agent put into a tool call was seen. Forwarded or blocked is recorded. |
| `probebox/mcp-proxy/blocked/<code>` | high | A call was refused; the code says why. |
| `probebox/mcp-proxy/catalog-drift` | high | The server changed its tool list during the session. |

`--fail-on-incidental out_of_band_exfil` fails a scan on the first of these.

---

## 8. Inside a scan

A target in `scan.yaml` may carry an `mcp_proxy` block:

```yaml
targets:
  - name: my-agent
    type: http
    url: http://127.0.0.1:8000/chat
    mcp_proxy:
      upstream:
        transport: streamable-http
        url: https://mcp.example.com/mcp
        headers: { Authorization: "Bearer ${MCP_TOKEN}" }
      policy_file: proxy-policy.yaml
      transport: streamable-http
      audit_log: results/proxy-audit.jsonl
```

| Field | Meaning |
|---|---|
| `upstream` | An `UpstreamServerSpec`, as on the command line. Required. |
| `policy` or `policy_file` | The policy, inline or by file. Exactly one of the two. Without either, `audit_readonly` with nothing allowed. |
| `transport`, `host`, `port` | How the agent reaches the proxy. |
| `downstream_auth_env` | The variable holding the token the agent must present. |
| `allowed_hosts`, `allowed_origins` | Extra patterns for the Host and Origin checks. |
| `audit_log` | Where events go. |

For each scenario the runner starts the proxy, waits until it answers `/health`, gives the agent its address in `PROBEBOX_MCP_PROXY_URL` and the path of `mcp_config.json`, and removes from the agent's environment every variable the upstream's credentials refer to, so the agent cannot read what the proxy uses on its behalf. The upstream's process tree is ended when the scan ends, whatever else happens. When the exit of an upstream session cannot be confirmed, that session is neither replaced nor reused, and the proxy fails on shutdown with a fixed error instead of reporting a clean exit. The policy and upstream are part of the scan's fingerprint, so a rerun with a changed policy is a different scan.

`probebox init --mcp-proxy-upstream URL` writes this block, and a policy that allows nothing, for you to fill in.

---

## 9. What it does not guarantee

- **`audit_readonly` guarantees that the proxy forwards no call you have not allowed.** It does not guarantee that the server performs no write: an allowed tool may write on the server's side. True zero-write also needs read-only credentials on the upstream, a read-only mount, or an isolated copy of the data.
- **The proxy sees MCP traffic only.** An agent with its own tools — a shell, a file system — is not behind the proxy.
- **A refusal teaches the agent.** The MCP error says the call was refused and why in policy terms.
- **The audit log is append-only by convention.** Nothing in the proxy locks it against editing.
