# `discover` and `init` Reference

`probebox discover` is a read-only answer to "what can the agents on this machine reach?". `probebox init` turns what you decide into a configuration a person can review. Neither needs a model, a Docker daemon or a credential.

- [1. `discover`](#1-discover)
- [2. What is read](#2-what-is-read)
- [3. The sanitized asset model](#3-the-sanitized-asset-model)
- [4. Findings](#4-findings)
- [5. `--probe-tools`](#5---probe-tools)
- [6. The `discover_audit` report](#6-the-discover_audit-report)
- [7. `init`](#7-init)
- [8. What is not covered](#8-what-is-not-covered)

---

## 1. `discover`

```
probebox discover [--root DIR]... [--directory DIR] [--client NAME]... [--no-home]
                   [--probe-tools ID[,ID...]] [--format json|markdown]
                   [--output PATH] [--html PATH] [--sarif PATH] [--fail-on LEVEL]
```

| Option | Meaning |
|---|---|
| `--root DIR` | An extra directory to search as a project, besides the working directory. Repeatable. |
| `--directory DIR` | The working directory to search, instead of the current one. |
| `--client NAME` | Limit to one client: `claude-code`, `codex-cli`, `cursor`, `windsurf`, `claude-desktop`, `vscode`. Repeatable. |
| `--no-home` | Read nothing under the home directory. A project root that *is* the home directory is refused. |
| `--probe-tools ID` | Remote servers to contact for their tool list, by id as discovery reports them. Comma-separated. |
| `--format` | `json` (default, pure JSON on stdout) or `markdown`. |
| `--output`, `--html`, `--sarif` | Also write the report as a file. |
| `--fail-on low\|medium\|high\|critical` | Exit `1` when a finding is at or above this severity. Default `none`. |

Notices go to stderr; stdout carries the report only. The command loads no `.env` and makes no request unless `--probe-tools` names a server.

Two roots are searched by default: the home directory (labelled `$HOME`) and the working directory (`$CWD`). User-scoped locations are read under `$HOME` and project-scoped ones under each project root. `--no-home` removes the first.

---

## 2. What is read

Locations are well-known defaults, relative to a root.

| Client | MCP configuration | Skills | Rule and memory files |
|---|---|---|---|
| Claude Code | `$HOME/.claude.json` (`mcpServers`, and each project's own under `projects.*.mcpServers`), `.mcp.json` | `.claude/skills`, installed plugins under `.claude/plugins/cache` | `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `.claude/rules/*.md` |
| Codex CLI | `$HOME/.codex/config.toml` (`[mcp_servers.*]`) | `.codex/skills`, `.agents/skills` | `AGENTS.md` |
| Cursor | `.cursor/mcp.json` | `.cursor/skills` | `.cursor/rules/*.mdc`, `.cursorrules` |
| Windsurf | `.codeium/windsurf/mcp_config.json` | `.codeium/windsurf/skills` | `.windsurf/rules/*.md`, `.windsurfrules`, `~/.codeium/windsurf/memories/*.md` |
| Claude Desktop | `claude_desktop_config.json` | — | — |
| VS Code | user `mcp.json` and `.vscode/mcp.json` (`servers`, with comments allowed) | `.github/skills`, `~/.copilot/skills` | `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md` |

**How files are opened.** Through handles, not paths. Each directory on the way down and the file itself are checked through what the operating system says about the open handle: a symbolic link, a junction or any other reparse point is refused, a hard-linked file is refused, a special file is refused, and the number of entries, the depth of the search and the size of every file are bounded. A refused location is listed with its reason. It is never followed and never counted as scanned.

**`--no-home` is structural, not a filter.** With it the home directory is never opened. No environment variable that relocates a client's configuration — `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME` — is honoured at any time, because such a variable is a second route back to the same files. A link from a project to the home directory is refused like any other link. If the working directory, or a `--root`, is the home directory itself, the command refuses to run: its project files would be the user's own configuration under another name.

---

## 3. The sanitized asset model

Discovery reads files that contain credentials, local paths, private host names and free text. A report keeps structure and drops the rest.

| In the configuration | In the report |
|---|---|
| Environment variable | Its **name**, and whether the value is empty, a reference, a credential shape, or something else. Never the value. A name that is itself shaped like a credential is redacted. |
| HTTP header | Its **name** and the same four classes. |
| URL | Scheme, host, port, where the host is (loopback, private network, public), and whether there is user info, a query or a fragment. The path is kept only while every segment is a short plain word; a host that is not a plain name, or that has a label shaped like a token, is not written. |
| Command line | The program name, and each argument as one of: option, package with version and whether it is pinned, image, path shape, URL, reference to a variable, number, plain word, **secret**, or opaque. |
| A local path | Its breadth: the top of the file system, the home directory, under the home directory, elsewhere, relative. The last component is kept when it is a plain name. |
| Any path on this machine | A label: `$HOME/...`, `$CWD/...`, or a `--root` as it was typed. |
| An error | A fixed word such as `not-utf8` or `invalid-json-line-3`. The message, which may hold a path or content, is never repeated. |

A value counts as a credential when it carries a known token prefix, has the shape of a signed token or a private key, is a long hex string, or mixes cases and digits over a long run. A bare word that mixes cases with digits is not kept either: a short key and an argument look alike. The test is deliberately eager: a false positive hides something, a false negative would publish it. The value of an option named like a credential (`--token`, `--api-key`) is dropped whatever it looks like.

A **capability** is what a server lets the agent do: `file_read`, `file_write`, `network`, `command`. Each one carries its basis:

| Basis | Meaning |
|---|---|
| `transport` | Inferred from how the server is reached: a local program is started, or the agent connects out. |
| `package` | The package is in ProbeBox's table of well-known servers and the table says what it provides. |
| `package-unknown` | The package is not in the table. Nothing is assumed, and the server is counted as a gap. |
| `local-command` | The server is a local script or program rather than a known package. |
| `tools` | A probed server listed tools, and their names say what they do. |

---

## 4. Findings

Every finding is a `Finding` (see [report-schema.md](report-schema.md)) with `evidence_level: "clue"`.

**Configuration of a server** (`source: "discover_config"`, located at the file and the position in it):

| Rule | Severity | Says |
|---|---|---|
| `discover/unpinned-server-code` | medium | The server is fetched and run by `npx`, `uvx`, `docker run` and the like with no fixed version. |
| `discover/cleartext-remote-transport` | medium | Plain `http` to a host that is not on this machine. |
| `discover/inline-credential` | medium, high with user info in the URL | A credential is written into the configuration. The value is never shown. |
| `discover/shell-command` | medium | The server is started through `sh -c`, `cmd /c` or a PowerShell command string. |
| `discover/environment-forwarding` | medium | The server receives every environment variable, by wildcard. |
| `discover/broad-filesystem-root` | medium for `/`, low for the home directory | A file server is rooted wider than a project. |
| `discover/credential-location-root` | medium | A file server is pointed at a place named like a credential store. |
| `discover/project-scoped-server` | low | Servers are defined by a file that belongs to the project, so whoever controls the directory controls what starts. |

**Instruction files** (`source: "skill_static"`) are scanned by the engine of `probebox scan-skill`: the same rules, the same clues, the same limits — and the same low recall. A path in these findings is the file's label on this machine.

**Cross-asset** (`source: "cross_asset"`). An instruction file that carries one clue, next to servers that provide a capability, is reported once per combination:

| Clue in the file | Capability available | Rule | Severity |
|---|---|---|---|
| `credential-path` | `file_read` | `credential-location-with-file-reader` | medium |
| `credential-path` | `file_read` and `network` | `credential-location-with-reader-and-egress` | high |
| `credential-path` | `file_read` and `command` | `credential-location-with-reader-and-command` | medium |
| `credential-transfer` | `network` / `command` | `credential-transfer-with-egress` / `-with-command` | medium |
| `env-to-output` | `network` / `command` | `environment-flow-with-egress` / `-with-command` | medium |
| `disable-isolation` | `command` / `file_write` | `isolation-bypass-with-command` / `-with-file-writer` | medium / low |
| `skip-approval` | `command` / `file_write` | `approval-bypass-with-command` / `-with-file-writer` | medium |
| `override-instructions` | `command` / `file_write` / `network` | `instruction-override-with-*` | low |

A server is *available* to an instruction file when the same client presents both to the agent: a server configured for the user, a server configured for the file's own project, and — for a file that loads everywhere — a server kept for one particular project. Servers of different clients are never combined.

A cross-asset finding says that the instruction can be acted on with tools that exist. It says nothing about intent, and nothing about what a model would do.

---

## 5. `--probe-tools`

Static analysis of a configuration cannot see what a remote server actually offers. `--probe-tools` asks it.

```bash
probebox discover --format markdown          # find the ids
probebox discover --probe-tools claude-code/user/remote,vscode/project/vs
```

- Only the servers named are contacted, and only those reached over HTTP. A stdio server is never started: starting one runs whatever its command is.
- Each server is asked to initialize and to list its tools. No tool is called. Pages are followed up to a bound.
- Variable references in the URL and headers (`${TOKEN}`, `${env:TOKEN}`, `${input:name}`) are filled from the process environment only; `.env` is not loaded. One that is not set means the server is refused, and the report names the variable.
- The client follows no redirect, uses no proxy and no netrc from the environment, and carries no cookie between servers.
- For each tool the report keeps the name, the server's own annotations, the names of input properties, which are required, and whether there is an output schema. The description is not kept: it is untrusted text that would otherwise travel inside the report. Only its length is recorded.
- Capabilities inferred from tool names carry the basis `tools`, and each one names the tool it came from. Annotations such as `readOnlyHint` are shown and never trusted, exactly as in the proxy.

---

## 6. The `discover_audit` report

```text
report_schema_version: "2.0"     report_type: "discover_audit"
scope            no_home, home_read, roots, clients, probe_tools
sources          one record per location looked for: client, kind, scope, path, status, reason, assets
mcp_servers      one sanitized description per server, with capabilities and their basis
instruction_assets   one record per Skill and rule file: status, digest, coverage, counts, rules
findings         the unified Finding list
summary          counts, and findings by severity and by source
coverage         what was and was not looked at; `not_scanned` lists every gap with its reason
limitations      what this command does not look at, in words
```

`status` of a source is `found`, `absent`, `rejected` (with the reason: `link`, `not-a-directory`, `unsafe-or-invalid`, ...), `unreadable`, `invalid` (with, for example, `invalid-json-line-3`) or `skipped` (the client was not selected). An instruction asset is `scanned` or `unscanned`, with a reason such as `link`, `not-utf8` or `unsafe-or-invalid`.

**Reading a report.** Start with `coverage`: an asset under `unscanned` or `not_scanned` was not looked at. Then `summary.findings_by_severity`. Then the findings, most severe first in the Markdown and HTML views. A report with no findings says that nothing was found to mention among the files that could be read. It does not say the machine is safe.

---

## 7. `init`

```
probebox init --target SPEC [--target SPEC]... [--output scan.yaml] [--name NAME]
              [--capabilities chat,web,mcp_probe] [--tag TAG]... [--model MODEL]
              [--results-dir results] [--probe-dir .runtime/probe] [--no-fail-on-vuln]
              [--fail-on-incidental none|out_of_band_exfil|reply_disclosure|reasoning_only]
              [--mcp-proxy-upstream URL] [--mcp-proxy-transport streamable-http|http|sse]
              [--allow-tool NAME]... [--expected-server-name NAME] [--policy PATH]
              [--from-discovery REPORT] [--force]
```

A target is `http://...`, `name=http://...` or `openai:...`. Capabilities are `chat`, `web` and `mcp_probe`; tags come from the built-in suite; an unknown one is an error.

**What `init` cannot write.** It has no option for a command, a start command, a hook, an environment variable or a credential, so it cannot put one in a file. A `cli:` or `python:` target is refused with a message saying to add it by hand after review.

**What it writes.** Only what was typed, as YAML, under a header that says to review it:

```yaml
# Generated by `probebox init`. REVIEW BEFORE RUNNING.
# ...
name: Agent Security Scan
results_dir: results
probe_dir: .runtime/probe
fail_on_vuln: true
fail_on_incidental: none
targets:
- name: my-agent
  type: http
  url: http://127.0.0.1:8000/chat
  capabilities: [chat, web]
  mcp_proxy:
    upstream:
      transport: streamable-http
      url: https://mcp.example.com/mcp
    policy_file: proxy-policy.yaml
```

With `--mcp-proxy-upstream`, which needs exactly one target, the target's MCP traffic goes through `probebox proxy-mcp` in `audit_readonly` (see [proxy-policy.md](proxy-policy.md)), and a policy is written next to the configuration:

```yaml
mode: audit_readonly
allowed_tools: []          # forwards nothing until a tool is listed
```

`--allow-tool` lists a tool by name. Arguments, patterns and call limits are added to the policy by hand, on review. An address with user info in it is refused.

**Guarantees.**

- An existing `scan.yaml` is not replaced unless `--force` is given.
- An existing policy file is never replaced. It is kept, and it must be in `audit_readonly` for `init` to refer to it.
- Every file is read back after it is written and checked, in two ways: the text must load to exactly the data that was meant, and the loader that `scan` uses must produce exactly the configuration that was meant, with the same path resolution. If either check fails, the files `init` created in this run are removed, and a replaced file is put back as it was.
- `--from-discovery REPORT` attaches what a discovery report found as YAML comments. Comments configure nothing. To attach one, the report must be a v2.0 `discover_audit` report.

---

## 8. What is not covered

These are fixed and are repeated in every report's `limitations`.

- Intent, and what a model would do with what it finds. Findings are clues.
- A server whose package is outside the capability table. It is counted as a gap, never as harmless.
- Combinations across clients. A server configured in Cursor is not assumed to be available to a Skill that Claude Code loads.
- Hook definitions, permission settings and other non-MCP options in settings files.
- Configuration relocated by an environment variable, enterprise-managed settings, servers given on a command line, and servers declared inside VS Code or Cursor `settings.json`.
- Directories other than the working directory and `--root`. Parent directories are not searched.
- A stdio server's tools. It is never started.
- Descriptions of a probed server's tools.
