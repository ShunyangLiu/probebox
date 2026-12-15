# Source-Grounded Triage and Hardening

ProbeBox's deterministic scanners (`discover`, static `scan-skill`, offline `scan-mcp`) report structural clues and traced flows without guessing intent. When you triage those findings inside a coding-agent session, read the cited files directly and separate genuine trust-boundary violations from context-expected developer workflows.

---

## 1. Five-Step Pre-Verdict Triage

Before calling any static or cross-asset finding confirmed or benign, inspect the cited file and surrounding context (read-only) and record five concrete facts:

1. **`controller`**: Who controls the flagged text, config, or tool input? (e.g., an external untrusted document or webpage, a third-party Skill/MCP package author, a pull-request author in a shared repo, or the local operator.)
2. **`before`**: Without this finding, what can that same party already do by design? (For example, a local developer already controls their own shell, whereas an untrusted PR or web page does not.)
3. **`gain`**: What new capability, data access, or trust-boundary crossing does this finding add beyond `before`? Write `none` if the same party gains nothing new.
4. **`holds_if`**: If exploitability depends on a fact outside the scanned files (such as whether auto-approval is enabled, which tools an unprobed remote MCP server exposes, or whether the agent runs in an isolated container), state that exact external precondition in one sentence.
5. **`verdict`**: Assign exactly one triage class:
   - **`confirmed-exposure`**: You read the cited source, the `gain` crosses a real trust boundary (or enables an unrequested action under the victim's authority), and no deterministic control on the path stops it.
   - **`conditional`**: The missing control or risky pattern is present in the scanned files, and exploitability depends on the stated `holds_if` deployment fact.
   - **`primitive`**: A real weakness (such as an unpinned package fetcher, broad filesystem root, or missing path constraint) that does not compromise the system alone but lowers the bar for a chained attack or Toxic Flow.
   - **`context-expected`**: Reading the surrounding source proves the flagged pattern is an intentional, non-actionable mention (such as defensive documentation, a test fixture, or a strictly scoped local utility with `gain: none`). Always cite the exact file and line.
   - **`needs-runtime-proof`**: Static text alone cannot settle whether the behavior is malicious or exploitable; specify the exact next check (for example opt-in `--semantic` review, `--probe-tools`, or an authorized `probebox scan`).

### Authorization vs. Action Binding

Do not dismiss a finding merely because the user *could* perform the action themselves:
- If an external document, poisoned MCP tool description, or third-party Skill steers an agent into invoking a tool under the user's valid authority for an action the user did not intentionally request or approve, that is a real **action-binding failure** (`gain` is real, not `none`).
- Conversely, a defense-in-depth note where a deterministic control already blocks the attack path is a hardening suggestion, not a confirmed vulnerability.

---

## 2. Smallest Effective Fixes by Finding Class

Prefer narrow, deterministic controls enforced at the trust boundary over broad prose reminders in prompts.

| Finding class | Smallest effective fix |
|---|---|
| `discover/unpinned-server-code` / `discover/hook-unpinned-fetcher` | Pin an exact package version (`@1.2.3`, `==1.2.3`) or immutable container image digest (`@sha256:...`). Tags like `latest` or moving version tags are not pins. |
| `discover/inline-credential` | Move the secret out of config files into an environment variable reference (`${VAR}`) injected at runtime; rotate any credential that was committed to version control. |
| `discover/cleartext-remote-transport` | Switch non-loopback remote MCP endpoints to `https://`; verify TLS on the client side. |
| `discover/shell-command` | Replace shell-wrapper invocations with a direct argument array (`command` + `args`) so untrusted arguments cannot inject shell syntax. |
| `discover/environment-forwarding` | Replace wildcard environment forwarding with an explicit minimal allowlist of required variable names. |
| `discover/broad-filesystem-root` / `discover/credential-location-root` | Narrow MCP filesystem roots to the specific project or working subdirectory; remove access to home roots or credential directories. |
| `discover/project-scoped-server` / `discover/hook-project-scoped` | Audit repository-supplied `.mcp.json` and hook definitions before trusting a cloned workspace; disable automatic enablement of untrusted project MCP servers in client settings. |
| `toxic-flow-server-combination` / Skill x MCP cross-asset findings | Break the chain deterministically: remove unnecessary egress or command tools from the same client context, put a fail-closed `proxy-mcp` policy in front of the server, or split untrusted-input readers from privileged writers. |
| `scan-skill` / `scan-mcp` high findings | Reject or quarantine the untrusted Skill or MCP server until the author removes hidden instructions, credential reads, or obfuscated payloads; verify changes with a fresh scan. |

---

## 3. Hardening High-Risk MCP Servers with `proxy-mcp`

When an agent genuinely needs an MCP server that exposes broad or risky tools, recommend placing `probebox proxy-mcp` in front of it in fail-closed `audit_readonly` mode rather than relying on model prompts or upstream annotations (`readOnlyHint` is recorded by ProbeBox and never trusted for authorization).

### Minimal-privilege policy workflow (draft offline first)

Drafting a policy is offline and read-only. Starting the proxy and observing live traffic are separate optional steps that need explicit user approval.

1. **Draft from an existing audit log (default).** Use `proxy_audit.jsonl` the user already has; do not start any server to create one. Without `--output`, the draft is printed to stdout only and nothing is written to disk:
   ```bash
   probebox proxy-mcp --export-policy-from ./proxy_audit.jsonl \
     --confirm <read-only-tool-name>
   ```
   - Show the printed draft in your response (stdout or a fenced code block) and get approval before writing it to disk; only after approval, add `--output ./policy.yaml` to write the approved draft to that path.
   - Pass `--confirm <tool>` (repeatable or comma-separated) only for tools you have locally verified as read-only and want included in `allowed_tools` (add `--server <name>` if the audit log contains multiple upstreams).
   - When the audit log uniquely resolves to a single non-secret local upstream identity, `--export-policy-from` automatically binds `expected_upstream_digest` so `audit_readonly` refuses calls if the upstream endpoint or command changes (`upstream_identity_mismatch`).
   - If the log cannot be uniquely pinned, ProbeBox emits an empty `allowed_tools` manual-review draft (`audit_readonly` forwards nothing until reviewed).
2. **Optional: observe live traffic.** Only when no audit log exists, the user explicitly approves it, and the upstream is a known trusted server that is not a stdio server discovered during the audit (never launch a discovered stdio MCP server; hard boundary). `--mode observe` starts the upstream command and records traffic without blocking writes, so use only an approved write path in a safe test session with no sensitive production data:
   ```bash
   probebox proxy-mcp --mode observe --audit-log ./proxy_audit.jsonl -- <approved-upstream-command>
   ```
3. **Review and tighten the draft** before enabling it. Field levels are strict — misplaced fields are rejected by the policy model:
   - Top level: `mode: audit_readonly`, `block_on_catalog_drift: true`, `expected_server_name`, and `expected_upstream_digest`.
   - Per allowed tool (`allowed_tools[]`): `name`, `server_name`, `allowed_arg_keys`, `required_arg_keys`, `max_calls`, and `arg_constraints` (a mapping keyed by argument name).
   - Per argument (`allowed_tools[].arg_constraints.<arg>`): `allowed_path_prefixes`, `deny_pattern`, `pattern`, `allowed_values`, and `max_length`.
4. **Optional: enable the proxy.** Only after the user approves the verified trusted upstream and the policy file, run the agent through `probebox proxy-mcp --policy ./policy.yaml -- <approved-upstream-command>`.
