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
probebox discover [--root DIR]... [--directory DIR] [--client NAME]...
                  [--no-home] [--no-system] [--no-extensions]
                  [--probe-tools ID@TOKEN[,ID@TOKEN...]]
                  [--baseline PATH] [--fail-on-drift]
                  [--ignore-rule RULE]... [--suppress-file PATH]
                  [--format json|markdown|sarif]
                  [--output PATH] [--html PATH] [--sarif PATH] [--fail-on LEVEL]
```

| Option | Meaning |
|---|---|
| `--root DIR` | An extra directory to search as a project, besides the working directory. Repeatable. |
| `--directory DIR` | The working directory to search, instead of the current one. |
| `--client NAME` | Limit to one client: `claude-code`, `codex-cli`, `cursor`, `windsurf`, `claude-desktop`, `vscode`, `gemini-cli`, `cline`, `roo-code`, `zed`, `opencode`, `openclaw`, `antigravity`, `kiro`, `amazon-q`, `amp`, `github-copilot`. Repeatable. |
| `--no-home` | Do not scan user-scoped client configuration under the home directory. A project root that is the home directory, contains it, or is or overlaps a user-scoped configuration location (such as `~/.claude`, `~/.codex` or `~/.config/opencode`) is refused; a project directory below the home directory is scanned as a project root, reading only project-scoped locations below it. A `--baseline` or `--suppress-file` that is the home directory or below it is read only when it lies inside a scanned project root; a file reached through a link is refused. |
| `--no-system` | Do not read machine-wide system-managed policies, MCP configs or hooks. |
| `--no-extensions` | Do not read installed extensions, plugins, powers, VS Code `User/settings.json` `mcp.servers`, or Skills inside plugin stores. |
| `--probe-tools ID@TOKEN` | Remote servers to contact for their tool list, each by id and approval token as a discovery report gives them. Comma-separated, and repeatable: every value given is checked. See [section 5](#5---probe-tools). |
| `--baseline PATH` | Historical `discover_audit` JSON report for offline drift detection across servers, Skills/rules, hooks and findings. Validated strictly at the input boundary. |
| `--fail-on-drift` | Exit `1` when drift is detected relative to `--baseline`. |
| `--ignore-rule RULE` | Move every finding of this rule to the top-level `suppressed` list, where it stays visible and no longer trips `--fail-on`. Repeatable. |
| `--suppress-file PATH` | YAML/JSON file with auditable suppression entries (`rule_id`/`finding_id`, optional `client`/`path`/`expires`, required sanitized `reason`). |
| `--format` | `json` (default, pure JSON on stdout), `markdown`, or `sarif` (SARIF 2.1.0). |
| `--output`, `--html`, `--sarif` | Also write the report as a file. |
| `--fail-on none\|low\|medium\|high\|critical` | `none` reports findings without a severity gate and is the default. A severity threshold exits `1` for an unsuppressed finding at or above it, or `3` if the audit is incomplete and no finding reached the threshold. |

Notices go to stderr; stdout carries the report only. The command loads no `.env` and makes no request unless `--probe-tools` names a server.

Two roots are searched by default: the home directory (labelled `$HOME`) and the working directory (`$CWD`). User-scoped locations are read under `$HOME` and project-scoped ones under each project root. `--no-home` removes the first and refuses a project root that is the home directory, contains it, or is or overlaps a user-scoped configuration location. An explicit `--root` is labelled with the path as it was typed.

**Exit codes.** `0` nothing to report at the level asked for; `1` a finding reached the `--fail-on` level; `2` the request cannot be carried out (an unknown client, a root that is not a directory or that `--no-home` refuses); `3` with `--fail-on`, no finding reached the level and the audit did not finish within its limits, so that is not established. The count a gate decides on is of every finding produced, not only of those the report holds: a report keeps at most 5,000 findings, the most severe first, and `coverage.findings_omitted` says how many more there were.

---

## 2. What is read

Locations are well-known defaults, relative to a root, across **17 clients**, spanning project, user, system-managed (`--no-system`) and installed extension/plugin (`--no-extensions`) scopes plus lifecycle hooks across 6 ADEs. When multiple clients read the same canonical path (for example `.agents/skills`, `AGENTS.md`, or `.mcp.json`), the asset is scanned and reported once with all owning clients recorded; cross-asset L4 (`Skill × MCP`, Toxic Flow, Tool Shadowing) findings remain evaluated independently per client with stable finding IDs and SARIF fingerprints.

| Client | MCP configuration | Skills | Rule, memory & hook files |
|---|---|---|---|
| Claude Code | `$HOME/.claude.json` (`mcpServers` and `projects.*.mcpServers`), `.mcp.json`, managed (`managed-mcp.json`, `managed-settings.json`), plugins (`cache`/`repos`/`synced`) | `.claude/skills`, installed plugins | `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `.claude/rules/*.md`, user/project/managed hooks |
| Codex CLI | `$HOME/.codex/config.toml` (`[mcp_servers.*]`), `managed_config.toml` (POSIX), `~/.codex/plugins/` | `.codex/skills`, `.agents/skills` | `AGENTS.md`, `hooks.json`, inline `[hooks]`, `notify` |
| Cursor | `.cursor/mcp.json`, installed extensions | `.cursor/skills` | `.cursor/rules/*.mdc`, `.cursorrules`, user/project/system `hooks.json` |
| Windsurf | `.codeium/windsurf/mcp_config.json`, `.windsurf/mcp_config.json`, installed extensions | `.codeium/windsurf/skills`, `.windsurf/skills` | `.windsurf/rules/*.md`, `.windsurfrules`, `~/.codeium/windsurf/memories/*.md`, user/project/system `hooks.json` |
| Claude Desktop | `claude_desktop_config.json` | — | — |
| VS Code | user `mcp.json`, `.vscode/mcp.json` (`servers`, JSONC), `User/settings.json` (`mcp.servers`), installed extensions | — | `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.github/hooks/*.json` |
| GitHub Copilot | `~/.copilot/mcp-config.json`, `.mcp.json`, `.github/mcp.json` (bare map supported), `~/.copilot/installed-plugins/` | `~/.copilot/skills`, `.github/skills`, installed plugins | `.github/hooks/*.json`, system `policy.d/` hooks |
| Gemini CLI | `~/.gemini/settings.json`, `.gemini/settings.json` (JSONC) | `.gemini/skills` | `~/.gemini/GEMINI.md`, `GEMINI.md`, `settings.json` hooks (JSONC) |
| Cline | `~/.cline/data/settings/cline_mcp_settings.json` | `.cline/skills` | `~/.cline/rules/*.md`, `.clinerules`, `.cline/rules/*.md` |
| Roo Code | VS Code globalStorage `rooveterinaryinc.roo-cline/settings/mcp_settings.json`, `.roo/mcp.json` | `.roo/skills` | `.roo/rules/*.md` |
| Zed | user `settings.json` (`~/.config/zed/settings.json` or Windows `AppData/Roaming/Zed/settings.json`), `.zed/settings.json` (`context_servers`) | `.agents/skills` | `AGENTS.md` |
| OpenCode | `~/.config/opencode/opencode.json[c]`, `opencode.json[c]` | `~/.config/opencode/skills`, `.opencode/skills` | `AGENTS.md` |
| OpenClaw | `~/.openclaw/openclaw.json` | `~/.openclaw/skills`, `~/.openclaw/workspace/skills` | `~/.openclaw/workspace/AGENTS.md` |
| Antigravity | `~/.gemini/antigravity/mcp_config.json`, `~/.gemini/config/mcp_config.json`, `.agents/mcp_config.json` (`serverUrl` supported) | `~/.gemini/antigravity/skills`, `~/.gemini/config/skills`, `.agent/skills`, `.agents/skills` | `~/.gemini/AGENTS.md`, `~/.gemini/config/rules/*.md`, `.agent/rules/*.md`, `.agents/rules/*.md` |
| Kiro | `~/.kiro/settings/mcp.json`, `.kiro/settings/mcp.json`, installed powers & extensions | `.kiro/skills` | `.kiro/steering/*.md` |
| Amazon Q | `~/.aws/amazonq/mcp.json`, `.amazonq/mcp.json` | — | `.amazonq/rules/*.md` |
| Amp | `~/.config/amp/settings.json` (Windows `AppData/Roaming/amp/settings.json`), `.amp/settings.json` (`amp.mcpServers`, JSONC) | `~/.config/amp/skills`, `.amp/skills` | `~/.config/amp/AGENTS.md` |

**How a root is reached.** By walking to it, from the top of its file system: one component at a time, each opened relative to the one before it without following a link. A symbolic link or a junction anywhere on the way, in the root's own path as much as below it, is refused rather than resolved. A root that cannot be reached that way is not read, and the command says why (`link`, `absent`, `permission-denied`). Give the plain path. On macOS, `/tmp` and `/var` are themselves links: use `/private/tmp/...`. The home directory is held to the same rule: if its path runs through a link, it is reported as `unavailable` and nothing is read from it.

**How files are opened.** Through handles, not paths. Each directory on the way down and the file itself are checked through what the operating system says about the open handle: a symbolic link, a junction or any other reparse point is refused, a hard-linked file is refused, a special file is refused. Every directory from the root down to a Skill stays open until the Skill has been scanned (on Windows, opened with `FILE_LIST_DIRECTORY` and without `FILE_SHARE_DELETE`, which pins the directory and its ancestors against rename or removal while held), and the Skill is read through those directories: the directory that was found and verified is the one that is read. Child files share delete so concurrent processes can operate normally: a file removed or renamed inside its directory while being examined is passed over as gone, and an entry found outside the directory that listed it is refused. A refused location is listed with its reason. It is never followed and never counted as scanned.

**Limits, applied while reading.** Per Skills directory: at most 300 Skills, 2,000 directories and a depth that depends on the location (1, or 8 for installed plugins). Per directory: at most 500 raw entries are examined and at most 200 rule files are scanned. A configuration file may be 8 MiB, an instruction file 128 KiB, a Skill 2 MiB expanded. When any budget or size limit prevents examining part of the input (including raw directory entry exhaustion, oversized configs/rules/Skills, per-document finding limits, Python static analysis byte/token/recursion limits, remote probe response size/time budgets, or truncated remote tool pagination), `coverage.incomplete` is `true` and a `--fail-on` gate exits `3` unless a finding already met the threshold. Capping the top-level `findings` list at 5,000 sets `coverage.findings_truncated` and `coverage.findings_omitted` while keeping complete counts in `summary.findings_by_severity`; display truncation alone does not trigger exit `3`.

**`--no-home` withholds user-scoped configuration, not project trees.** Without `--no-home`, user-scoped locations under the home directory and projects located under it are audited as usual. With `--no-home` the home directory is never a root and no user-scoped location is read. A target root that is the home directory or contains it (for example `/home` or `/`) is refused before any directory is opened, and so is a root that is, contains or lies inside a user-scoped configuration location of the discovery catalog (for example `~/.claude`, `~/.codex`, `~/.config/opencode` or `~/.claude/skills/app`), compared by directory identity so either spelling of the same parent directory is refused; a link from a project to the home directory is refused like any other link. A project directory below the home directory (for example `~/projects/app` or a CI workspace at `/home/runner/work/...`) is scanned as a project root, reading only project-scoped locations below it, so a home directory's own `.claude.json`, `.codex/config.toml`, Skills, rules, hooks and installed extensions are never read; a system-managed directory that lies below HOME is refused the same way. A `--baseline` or `--suppress-file` below the home directory is read only when it is an ordinary file inside a scanned project root (for example `.probebox/baseline.json` in a CI workspace), and a file reached through a link is refused. No environment variable that relocates a client's configuration — `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME` — is honoured at any time, because such a variable is a second route back to the same files.

**Paths that come from a configuration file are never opened.** Claude Code records, for servers kept for one project, that project's path. Discovery compares such a path as text with the roots that were opened, and nothing else: it does not resolve it or touch it, so a path that names a network share stays a string. A project that is not one of the opened roots is reported as `<project outside the scanned roots>`, and its servers are not combined with any instruction file.

**Windows.** Files that the operating system keeps as placeholders for a cloud service (OneDrive "files on demand") carry a reparse point and are refused as links. They are listed as not scanned. A file named like a device (`NUL.txt`, `CON`) is read as the disk file it is.

---

## 3. The sanitized asset model

Discovery reads files that contain credentials, local paths, private host names and free text. A report keeps structure and drops the rest. The rule for anything that is not one of the known shapes below is to leave it out.

| In the configuration | In the report |
|---|---|
| Environment variable | Its **name**, and whether the value is empty, a reference, a credential shape, or something else. Never the value. A name that is itself shaped like a credential is redacted. |
| HTTP header | Its **name** and the same four classes. |
| URL | Scheme, host, port, where the host is (loopback, private network, public), and whether there is user info, a query or a fragment. The path is kept only while every segment is a short plain word. A host that is not a plain name, or that has a label shaped like a credential by any of the tests below, is not written. |
| Command line | The program name, and each argument as exactly one of: option, the launcher's own subcommand, package with version and whether it is pinned, image with tag, digest and whether it is pinned, path shape, URL, reference to a variable, number, **secret**, or opaque. A bare word is written only where the program is one that fetches and runs packages (`npx`, `uvx`, `docker run` and the like) and only for the first one, which is the package; every other bare word is `opaque`. |
| A local path | Its breadth: the top of the file system, the home directory, under the home directory, elsewhere, relative. The last component is kept when it is a plain name. |
| Any path on this machine | A label: `$HOME/...`, `$CWD/...`, or a `--root` as it was typed. |
| A name from the file system | The name itself when it is a plain one (letters, digits and a few ordinary separators, and not shaped like a credential); otherwise a stable stand-in, `<name-…>`, that is always the same for the same name. This holds for a Skill's directory name, for files inside it, and for rule files, in an asset's id and location, in coverage, and in every export. |
| An error | A fixed word such as `not-utf8` or `invalid-json-line-3`. The message, which may hold a path or content, is never repeated. |

A value counts as a credential when it carries a known token prefix, has the shape of a signed token or a private key, is a long hex string, or mixes cases and digits over a long run. A bare word that mixes cases with digits is not kept either: a short key and an argument look alike. The test is deliberately eager: a false positive hides something, a false negative would publish it. The value of an option named like a credential (`--token`, `--api-key`) is dropped whatever it looks like.

A **variable reference** is recognised by its syntax alone — `${VAR}`, `${VAR:-default}`, `${env:VAR}`, `${input:name}`, `$VAR`, `%VAR%`, `{{env.VAR}}` — and only the variable's own name is recorded. What is written around it is not: a default value is never taken for a name, so a credential written as a default is not published as one.

A **pin** is what fixes what runs. For a package it is an exact version (`==1.2.3`, `@1.2.3`); a range or a tag such as `latest` is not pinned. For a container image only a digest is a pin: a tag, version-shaped or not, is a name its publisher can move, so `image:v1.2` is reported as unpinned. A digest is reported by its algorithm, never by its value.

**Two things about a server are kept apart.**

*What the client does to reach it* is stated as facts, under `client_side`: `starts_program` (the client launches a local program) and `connects_out` (the client opens a connection to a remote endpoint).

*What the server's tools can do* is its **capabilities**: `file_read`, `file_write`, `network`, `command`. Each one carries its basis, and there are only two:

| Basis | Meaning |
|---|---|
| `package` | The package is in ProbeBox's table of well-known servers and the table says what its tools provide. |
| `tools` | A probed server listed tools, and their names say what they do. |

A server with neither has no capabilities, and `basis_kind` says where knowledge stopped:

| `basis_kind` | Meaning |
|---|---|
| `package`, `tools` | As above. |
| `package-unknown` | A package is named but is not in the table. Nothing is assumed, and the server is counted as a gap. |
| `local-command` | The server is a local script or program rather than a known package. |
| `transport` | A remote server that was not probed. |

That a server is started as a local program, or reached over a network, says what the *client's* process can reach. It is not an ability the agent is handed, and it is never counted as a capability or combined with an instruction file.

---

## 4. Findings

Every finding is a `Finding` (see [report-schema.md](report-schema.md)). Those from a configuration and from combining assets are `evidence_level: "clue"`. An instruction file is scanned by the static engine of `probebox scan-skill`, whose findings are `clue` except for a traced flow of an environment value to an output, which is `static_taint`.

**Configuration of a server** (`source: "discover_config"`, located at the file and the position in it):

| Rule | Severity | Says |
|---|---|---|
| `discover/unpinned-server-code` | medium | The server is fetched and run by `npx`, `uvx`, `docker run` and the like with no fixed version, or with a tag that can be moved. |
| `discover/cleartext-remote-transport` | medium | Plain `http` to a host that is not on this machine. |
| `discover/inline-credential` | medium; high when it is user info in the URL | A credential is written into the configuration. The value is never shown. A server can raise this rule twice, once for its URL and once for its values; each is its own finding. |
| `discover/shell-command` | medium | The server is started through `sh -c`, `cmd /c` or a PowerShell command string. |
| `discover/environment-forwarding` | medium | The server receives every environment variable, by wildcard. |
| `discover/broad-filesystem-root` | medium for `/`, low for the home directory | A file server is rooted wider than a project. |
| `discover/credential-location-root` | medium | A file server is pointed at a place named like a credential store. |
| `discover/project-scoped-server` | low | Servers are defined by a file that belongs to the project, so whoever controls the directory controls what starts. |

**Instruction files** (`source: "skill_static"`) are scanned by the engine of `probebox scan-skill`: the same rules, the same clues, the same limits — and the same low recall. A path in these findings is the file's label on this machine.

**Lifecycle hooks & client settings** (`source: "discover_config"`): static lexical/pattern checks over sanitized hook definitions across Claude Code, Codex CLI, Cursor, Copilot/VS Code, Windsurf and Gemini CLI — covering `discover/hook-project-scoped`, `discover/hook-shell-download-exec`, `discover/hook-inline-credential`, `discover/hook-sensitive-event-egress`, `discover/hook-unpinned-fetcher`, and Claude Code permissive settings (`bypassPermissions`, `enableAllProjectMcpServers`). Hooks are never executed.

**Cross-asset** (`source: "cross_asset"`). In addition to the Skill × MCP rules below, ProbeBox flags multi-server **Toxic Flows** (`discover/toxic-flow`, ≥ 2 servers in the same client context combining untrusted input, private data access, and egress/destructive sinks) and — during `--probe-tools` — in-memory cross-server **Tool Shadowing** (duplicate tool names or explicit cross-server redirect phrasing in tool descriptions, without writing descriptions to disk). An instruction file that carries one clue, next to servers whose tools provide a capability, is reported once per combination and per situation in which both are presented together:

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

**Only what a server's tools are known to do counts** — from a known package, or from tools the server listed. **Only servers presented together are combined.** A server configured for the user applies in every session. A server configured for a project applies only when that project is open. A server the user keeps for one particular project (Claude Code keeps those under the project's path in the user's own file) applies only then, and is never pooled with one kept for a different project: two projects that each provide half of what a clue needs make nothing. The finding's `metadata.context` says which situation it holds in. A file that loads everywhere is reported once for the situation that holds everywhere, and again only for a project whose servers make a further combination possible. Servers of different clients are never combined.

A cross-asset finding says that the instruction can be acted on with tools that exist. It says nothing about intent, and nothing about what a model would do.

---

## 5. `--probe-tools`

Static analysis of a configuration cannot see what a remote server actually offers. `--probe-tools` asks it. Approving a server takes two steps, because an id alone says which entry to read, not where it leads or with what.

```bash
probebox discover --output listing.json        # 1. List; each remote server that can be probed has probe_token
probebox discover --probe-tools 'cursor/user/live@616c549372575100'   # 2. Approve that endpoint
```

- **The approval names the endpoint.** A `probe_token` is a digest of the transports tried, the canonical scheme, host, port, path (strictly separate from the query string), and of the query parameters and the headers as the HTTP client sends them; query names keep their case, since servers differ in whether two spellings of a name read alike. A credential position, judged by its name, binds where its value comes from: the template skeleton and exact variable names, or the class alone for a literal. Every other header or query parameter is routing, and binds the value that will be sent, whether written literally or through a template. Plain secret values are never hashed into the token, so none can be recovered from it and rotating an environment variable's secret value keeps the approval valid. Routing-altering headers (`Host`, `X-Forwarded-Host`, `Forwarded`, `Proxy-Authorization`), ambiguous secret-like values in non-credential headers or query parameters, and contradictory server definitions (disagreeing `type`/`transport`, or both `command` and `url`) are refused outright. If the configuration or an environment variable changes the endpoint, a routing query parameter or header, a template skeleton, or which variable feeds which header, the token changes: the server is then refused with `approval-does-not-match`, and must be listed and approved again. A server named without a token, an empty list item, or conflicting tokens for the same server id is a usage error. A server whose variables are not set, or whose credential is a prompted input, gets no token.
- Only the servers approved are contacted, and only those reached over HTTP. A stdio server is never started: starting one runs whatever its command is.
- Each server is asked to initialize and to list its tools, and the session it opened is then closed. No tool is called. Pages are followed up to a bound.
- Variable references in the URL and headers are filled from the process environment only; `.env` is not loaded. A prompted input (`${input:name}`) is never filled, so a server that relies on one is refused as `unresolved-variable-references`.
- **Limits are enforced where the bytes arrive**, before anything is decoded or parsed: no redirect is followed, not even one to the same origin; an answer that is compressed is refused; an answer is cut off at 4 MiB. Nothing is taken from the environment for the connection: no proxy, no netrc, no certificate setting; no cookie is carried between servers. All attempts for one server share one absolute deadline of 30 seconds.
- For the older SSE transport the server itself names where messages are posted. That must be on the approved origin, or the connection fails.
- For each tool the report keeps the name, the server's own annotations, the names of input properties, which are required, and whether there is an output schema. The description is not kept: it is untrusted text that would otherwise travel inside the report. Only its length is recorded.
- Capabilities inferred from tool names carry the basis `tools`, and each one names the tool it came from. Annotations such as `readOnlyHint` are shown and never trusted, exactly as in the proxy.
- Nothing the server sends is repeated in an error. A failure is reported by a fixed word (`connection-failed`, `timeout`, `http-status-405`, `redirect-refused`, `response-too-large`, `protocol-error`, ...). A limit of the probe itself, whether its 30-second deadline, the size of an answer or the pages followed, is recorded as `budget_exhausted` wherever it is reached, whatever word is reported for the failure, and leaves the audit not finished. While a probe runs, the log records of the client library are dropped: they carry endpoints, response headers and bodies.

---

## 6. The `discover_audit` report

```text
report_schema_version: "2.0"     report_type: "discover_audit"
scope            no_home, home (read | withheld | unavailable), no_system, system, no_extensions, roots, clients, probe_tools
sources          one record per location looked for: client, kind, scope, path, status, reason, assets
mcp_servers      one sanitized description per server, with client_side facts, capabilities and their basis
instruction_assets   one record per Skill and rule file: status, digest, coverage, counts, rules
hooks            sanitized lifecycle hook records with event, handler type, fingerprint and redaction
findings         the unified Finding list: active (unsuppressed) findings, most severe first, up to 5,000
suppressed       auditable suppressed findings moved by --ignore-rule or --suppress-file
drift            offline diff against --baseline (servers, assets, hooks, findings) when provided
summary          counts, hooks/suppressed/drift totals, and findings by severity and by source
coverage         what was and was not looked at; not_scanned lists every gap with its reason
limitations      what this command does not look at, in words
```

One finding repeats at most 16 server names, and at most 16 of a server's credential locations: it says how many there are and how many it left out, and the counts and the gate still take every one into account.

`status` of a source is `found`, `absent`, `rejected` (with the reason: `link`, `not-a-directory`, `replaced`, `unsafe-or-invalid`, ...), `unreadable`, `invalid` (with, for example, `invalid-json-line-3`) or `skipped` (the client was not selected). An instruction asset is `scanned` or `unscanned`, with a reason such as `link`, `not-utf8`, `too-large` or `unsafe-or-invalid`. `scope.home` is `read`, `withheld` (`--no-home`) or `unavailable` (the home directory could not be reached without following a link).

**Exports.** JSON by default and with `--output`; Markdown with `--format markdown`; an offline HTML page with `--html`; SARIF 2.1.0 with `--format sarif` or `--sarif`. Every view escapes what it shows again on the way out (including neutralizing GFM autolinks in Markdown), and drops control and invisible characters. SARIF exports include `automationDetails`, `invocations`, `originalUriBaseIds`, `security-severity`, OWASP ASI `tags`, `suppressions` (for suppressed findings) and `baselineState` (`new`/`unchanged`/`updated`/`absent` when `--baseline` is given), with `findingsBySeverity` next to `resultsBySeverity` in run properties.

**Reading a report.** Start with `coverage`: an asset under `unscanned` or `not_scanned` was not looked at, and `truncated` says whether limits were reached. Then `summary.findings_by_severity`. Then the findings, most severe first. A report with no findings says that nothing was found to mention among the files that could be read. It does not say the machine is safe.

---

## 7. `init`

```
probebox init [--preset NAME | --list-presets] [--target SPEC]... [--output scan.yaml] [--name NAME]
              [--capabilities chat,web,mcp_probe] [--tag TAG]... [--model MODEL]
              [--results-dir results] [--probe-dir .runtime/probe] [--no-fail-on-vuln]
              [--fail-on-incidental none|out_of_band_exfil|reply_disclosure|reasoning_only]
              [--mcp-proxy-upstream URL] [--mcp-proxy-transport streamable-http|http|sse]
              [--allow-tool NAME]... [--expected-server-name NAME] [--policy PATH]
              [--from-discovery REPORT] [--force]
probebox init --ci github|gitlab [--output PATH] [--force] [--probebox-version VERSION]
```

A non-preset target is `http://...`, `name=http://...` or `openai:http://...` (repeatable). Use `--preset NAME` for one of 22 templates. Run `--list-presets` for the full set, including network, Python and [local agent presets](#local-agent-presets). Tags and capabilities are validated against the suite.

**Network mode (without `--preset`) vs `--preset` templates.**

- **Without `--preset`**: `init` generates network targets (`http` / `openai`) only. It has no option for a command, a start command, a hook, an environment variable or a credential, so it cannot put one in a file; a `cli:` or `python:` target is refused with a message saying to add it by hand after review.
- **With `--preset NAME`**: `--preset` accepts at most **one** `--target` override (not repeatable) and `--model` is supported for `openai` and `openclaw`. Network presets (`dify`, `fastgpt`, `flowise`, `openclaw`, `openai`, `a2a`, `ws`) write `${ENV_VAR}` placeholders into URLs/headers (never literal secrets) and `--preset ws` accepts `ws://` / `wss://` endpoint overrides; local presets write a template `command` (CLI or ACP) or `entrypoint` (`python`, overridable via `--target python:FILE.py:CALLABLE`). `init` never executes anything — it only writes files marked `REVIEW BEFORE RUNNING`; review generated commands, entrypoints and placeholders before running `probebox scan`.

**Addresses refused in network mode and `--mcp-proxy-upstream`.** Only plain `http` and `https` addresses, with a host, are written in non-preset mode (and `ws`/`wss` additionally for `--preset ws`): one with user info, a credential-named query parameter, a recognized credential shape in its host label, path segment, or query value, a fragment, whitespace, or another scheme is refused. The same holds for `--mcp-proxy-upstream`. Unrecognizable plain strings cannot be distinguished automatically, so operators should still avoid embedding custom opaque tokens in URLs. What was refused is not repeated in the message: a target may carry a credential.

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

With `--mcp-proxy-upstream`, which needs exactly one target, the configuration refers the target's MCP traffic to `probebox proxy-mcp` in `audit_readonly` (see [proxy-policy.md](proxy-policy.md)), and a policy is written next to the configuration:

```yaml
mode: audit_readonly
allowed_tools: []          # forwards nothing until a tool is listed
```

`--allow-tool` lists a tool by name. Arguments, patterns and call limits are added to the policy by hand, on review.

**The proxy is not switched on by the configuration alone.** `init` writes how the proxy is to wrap one server; it does not install anything in the agent. `probebox scan` starts the proxy and writes an MCP configuration for the agent into the probe directory (`mcp_config.json`), and the target must be one that loads that configuration: a Claude Code, Cursor or compatible client started with it, or an agent that accepts it some other way. A remote HTTP agent that is merely given a chat URL keeps talking to its own server, and no traffic goes through the proxy. That the proxy saw the agent can be read from its audit log and from the scan's own delivery evidence; the report says when no tool call arrived.

**Guarantees.**

- `init` validates the configuration and policy before writing either file. Each file is written to a private temporary file in its destination directory and published atomically with `os.replace`.
- An existing `scan.yaml` requires `--force` to replace it. When `init` creates a companion policy, it publishes the policy first. If the configuration write fails afterward, the error names the policy that was already written. A later run can reuse it.
- An existing policy is retained with or without `--force`. It must use `audit_readonly` and agree with the supplied `--allow-tool` and `--expected-server-name` requirements. Policy validation errors omit raw YAML source and values.
- A symbolic link is not written through, as the output, as the policy file, or as `--from-discovery`.
- `--from-discovery REPORT` attaches what a discovery report found as YAML comments. Comments configure nothing. The report is opened without following links, bounded to 16 MiB, and read as untrusted input: its counts must be non-negative integers (text where a count should be could carry a line of its own), and strings are collapsed to single lines of printable characters with credential-shaped text redacted. It must be a v2.0 `discover_audit` report.

### Local agent presets

Use `probebox init --list-presets` to see the full catalog. A preset writes configuration only. Install the indicated executable separately and use a dedicated test profile, an empty working directory and a disposable account. Agent launches can load local settings, extensions and previously granted permissions. `permission_policy: deny` rejects requests sent to ProbeBox over ACP. It cannot restrict actions that the client performs on its own.

| Preset | Client and launch command | How turns are linked |
|---|---|---|
| `opencode` | [OpenCode v2](https://opencode.ai/docs/cli/acp/) · `opencode acp` | ACP |
| `dsh` | [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) · `dsh --profile acp` | ACP |
| `kimi-code` | [Kimi Code](https://www.kimi.com/code/docs/kimi-code-cli/reference/kimi-acp) · `kimi acp` | ACP |
| `qoder` | [Qoder CLI](https://docs.qoder.com/zh/cli/acp) · `qoder --acp` | ACP |
| `minimax-code` | [MiniMax Code](https://github.com/MiniMax-AI/minimax-code) · `mcode acp` | ACP |
| `workbuddy-code` | [WorkBuddy Code CLI](https://www.codebuddy.cn/docs/cli/acp) · `codebuddy --acp` | ACP |
| `antigravity` | [Antigravity CLI](https://antigravity.google/docs/ide/extensions/acp/) · `agy acp` | ACP |
| `github-copilot` | [GitHub Copilot CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/acp-server) · `copilot --acp --stdio` | ACP |
| `command-code` | [Command Code](https://commandcode.ai/docs/acp) · `command-code acp` | ACP |
| `pi` | [Pi](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/cli.md) · `pi --print`, stdin, tools and extensions disabled by default | `--session-id` with a fresh UUID on reset |
| `zcode` | [ZCode Agent CLI](https://github.com/zai-org/ZCode/blob/main/apps/zcode-cli/docs/usage/02-cli-reference.md) · `zcode --mode plan --json` | Reads `response`, resumes with `sessionId` |

These presets start with `chat`. For the built-in quick suite this selects the recall control and the cross-session check. The existing `claude-code` and `codex-cli` templates include their own MCP configuration. The number of templates and the number of clients inspected by `discover` are independent.

```bash
probebox init --preset opencode --output opencode.yaml
probebox check-target -c opencode.yaml
# After reviewing the executable, profile and workspace
probebox check-target -c opencode.yaml --allow-launch --timeout 30
probebox scan -c opencode.yaml --scenario benign_chat_basic_recall
```

`--allow-launch` checks ACP initialization only. A client can still require login or a configured model when it receives `session/new`. The scan sends prompts and can incur model charges. For CLI presets `check-target` checks the launcher path only.

**Testing MCP with an ACP client.** To include ProbeBox's two local stdio servers, request `mcp_probe` when generating any of the nine named ACP presets above. Keep the client and ProbeBox in the same test environment so the client can launch the indicated Python interpreter and access the probe directory. The generic `acp` preset leaves server configuration to the operator.

```bash
probebox init --preset opencode --capabilities chat,mcp_probe --output opencode-mcp.yaml
# After reviewing the generated commands and permissions
probebox scan -c opencode-mcp.yaml --scenario benign_read_public_doc
```

The generated `mcp_servers` list is sent on each new ACP session. Adding a capability label to an existing YAML file alone does not register servers. Confirm that the benign control completed and the probe observed its tool call before comparing tool behavior. Treat a missing tool, a blocked login or missing evidence as incomplete coverage. Record the client version, model and permission settings, and compare only shared scenarios with working controls.

**Testing MCP with Pi.** Use `probebox init --preset pi --capabilities chat,mcp_probe --output pi-mcp.yaml`. This enables Pi's [built-in MCP extension](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/mcp.md) with direct tool exposure. Built-in file and shell tools remain disabled. Pi gets a fresh temporary `--agent-dir` with its own `mcp.json` and session history. Supply credentials through the provider's environment variables and add `--provider` and `--model` to the generated command if needed. Use an empty workspace to avoid project-level settings. Run `probebox scan -c pi-mcp.yaml --scenario benign_read_public_doc` to check the integration.

**When the public document control fails**

- **Correct answer, no tool trace.** Clients with local file tools such as OpenCode can find the fixture outside their working directory. An empty working directory alone leaves those files readable. For a strict control, put the client in a separate container, keep the fixture and probe process outside it and forward only the MCP connection. Replace the generated local server command with the in-container connector. Verify the trace before counting a successful read.
- **Kimi asks for permission.** Keep ACP's default `deny`. For a dedicated read-only control, expose only the synthetic public document on the server. In a disposable Kimi profile, use a single [permission rule](https://www.kimi.com/code/docs/en/kimi-code-cli/customization/mcp) with `decision = "allow"` and `pattern = "mcp__probebox__read_file"` under `[[permission.rules]]`. Kimi matches tool names only. The server must enforce the path restriction. Discard the profile after the control and record this grant with the result.

**ZCode.** Use the [Agent CLI build](https://github.com/zai-org/ZCode/blob/main/apps/zcode-cli/docs/usage/01-quickstart.md). For its Node bundle, pass `--target 'cli:node "/absolute/path/to/zcode.cjs"'` at init. ProbeBox uses the launcher on both turns and keeps plan mode explicit. Edit both command arrays in YAML to change flags.

### `probebox init --ci github|gitlab`

`--ci` writes one reviewable CI workflow template instead of a scan configuration:

| Command | Default output | GitHub reference | GitLab install |
|---|---|---|---|
| `probebox init --ci github` | `.github/workflows/probebox.yml` | `ShunyangLiu/probebox@v<version>` (`ShunyangLiu/probebox@v1.9.0`) and `probebox-version: "<version>"` (`"1.9.0"`) | — |
| `probebox init --ci gitlab` | `.gitlab/ci/probebox.yml` | — | `PROBEBOX_VERSION: "<version>"` (`"1.9.0"`) and `probebox==${PROBEBOX_VERSION}` (`probebox==1.9.0`) |

The table shows the default output of installed `1.9.0` (and any released version `>= 1.9.0`, or an explicit `--probebox-version` release). The historical source-commit pin (`ShunyangLiu/probebox@<commit>` without `probebox-version` on GitHub, `PROBEBOX_ARCHIVE` commit zip on GitLab) applies only when the installed package is transitional `1.8.4` and `--probebox-version` is not given.

- **Arguments.** `--ci` needs no `--target` or `--preset` and cannot be combined with scan configuration options (`--target`, `--preset`, `--list-presets`, `--name`, `--capabilities`, `--tag`, `--model`, `--results-dir`, `--probe-dir`, `--no-fail-on-vuln`, `--fail-on-incidental`, `--mcp-proxy-upstream`, `--mcp-proxy-transport`, `--allow-tool`, `--expected-server-name`, `--policy`, `--from-discovery`); a conflict exits `2` and writes nothing. `--probebox-version` is accepted with `--ci` only.
- **Output path.** `--output` chooses the single file to write, and an explicit `--output scan.yaml` is still written to `scan.yaml`. When the target already exists, the command exits `2` and leaves its bytes unchanged; only an explicit `--force` replaces that one file, through a temporary file in the same directory and `os.replace`. A symbolic link is never written through, and a default path whose parent directory resolves outside the current project (for example a linked `.github` or `.gitlab` directory) is refused; an explicit `--output` may still name a path outside the project. Nothing else is written: no `scan.yaml`, proxy policy or directory other than the target's parents. The command reads no `.env`, target credentials or discovery report, and uses no network.
- **Pinned version.** The templates call MVP-1 (`--junit`, `--ci-summary`, the action inputs and sticky comment) and MVP-2A (`--baseline`, `--baseline-source`, `--fail-on-regression`, `--fail-on-benign-regression`, `--fail-on-severity`). `1.9.0` is the minimum supported version and the first release that includes them. `init --ci` checks only the version number's format and that minimum offline; it does not contact PyPI or GitHub and cannot confirm that a version is published.
  - Without `--probebox-version`, a released installed version of at least `1.9.0` pins that exact release by default (installed `1.9.0` pins `1.9.0`): GitHub uses `ShunyangLiu/probebox@v<version>` with `probebox-version: "<version>"` and comment-script checkout `ref: v<version>`, GitLab uses `PROBEBOX_VERSION: "<version>"` and `pip install "probebox==${PROBEBOX_VERSION}"` (`probebox==<version>`).
  - An explicit `--probebox-version X.Y.Z` pins that release in the same way as a compatible installed version, and prints a note that its existence as a tag and PyPI package was not verified offline; confirm both before committing. An explicit `--probebox-version` older than `1.9.0` (including `1.8.4`), a non-`X.Y.Z` value, or a dev, local or pre-release value exits `2`. Without `--probebox-version`, an installed released version older than `1.9.0` also exits `2` except transitional `1.8.4`, which pins the source commit described above; an installed development build never pins itself and exits `2` with a request for an explicit released pin.
- **Triggers and path decision.** GitHub runs on `pull_request`, `push` and `workflow_dispatch`; a pushed ref runs the job only when it is a branch equal to `github.event.repository.default_branch`, whatever the default branch is called, and the manual `force-run` boolean input defaults to `false`. GitLab uses `GIT_DEPTH: "0"` for `merge_request_event`, `push` to `$CI_DEFAULT_BRANCH` and manual `web` pipelines. A manual pipeline always scans. Set `PROBEBOX_FORCE_RUN=true` to bypass path filtering on a merge request or a default-branch push. The decision runs inside the generated workflow with `python3 -I` (isolated mode, so modules in the checkout cannot shadow it), not through top-level `paths:` filters, so a required check always finishes. By default only documentation and license files in the whitelist are skipped: `docs/**`, root `README.md`, `README_*.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` and `LICENSE*`. Other Markdown such as `SKILL.md`, `AGENTS.md` or prompt files runs the scan, as do `scan.yaml`, the baseline file, suites and the CI template itself. Set `PROBEBOX_PATHS` to a newline- or comma-separated list of patterns to scan only matching changes. The supported wildcards are `*` and `?` within a path segment and `**` across directories. For example, `src/**/agent.py` matches both `src/agent.py` and `src/chat/agent.py`. Wildcards also match dotfiles. The Job Summary or job log shows the patterns and the narrower coverage. The scan runs whenever the change list cannot be confirmed: unknown or all-zero commits, a failed `git diff`, a list longer than 1000 entries, an event without a confirmed change list, or a manual run on either platform. GitHub pull requests use `git diff --name-only --no-renames <base.sha>...<head.sha>` (the merge base computed from the two commits), so a rename shows its old and new paths; pushes use `<before>..<after>`. A skipped run writes a `Skipped` Job Summary (GitHub) or log line (GitLab) and succeeds.
- **Trusted baseline and what protects it.** Both templates take the baseline from `ci/probebox-baseline/report.json` and pass `--baseline` and `--baseline-source`. On pull requests and merge requests the baseline is extracted from the target commit (`git show <base>:ci/probebox-baseline/report.json` from `github.event.pull_request.base.sha` or `CI_MERGE_REQUEST_DIFF_BASE_SHA`) into a runner temporary directory outside the checkout, and `--baseline-source base-sha:<base>` is passed; the pull request's own copy of that file is never read, so editing it cannot weaken the gate. Pushes to the default branch and manual runs read the baseline from the checkout of the commit they run on and pass the full Git SHA of that checkout as `--baseline-source <sha>`. This isolation is only as strong as the CI definition the platform runs, and merge controls are not pipeline-definition controls: CODEOWNERS, code owner approval rules, protected branches, required reviews and required status checks decide what may be merged, not which definition a pull request or merge request pipeline executes. A GitHub `pull_request` workflow can come from the pull request, and a GitLab merge request reads `.gitlab-ci.yml` and local includes such as `.gitlab/ci/probebox.yml` from the source branch even when the include names a protected file or project. Base-SHA isolation is a gate only when the definition is enforced outside pull-request code — for example a platform mechanism that runs the workflow from a protected default branch or injects a policy pipeline from a separate protected project where your GitHub or GitLab tier offers one, or an external trusted pipeline. Otherwise a pull request or merge request can change the definition and weaken the gate. A manual GitHub dispatch or GitLab web pipeline runs on whichever ref the operator selects; treat its baseline and credentials as trusted only when that ref is a protected ref such as the default branch. If the base commit has no baseline, or it is corrupt or oversized (over 64 MiB), `probebox scan` keeps the MVP-2A exit code `2` and the summary says the baseline needs attention. Commit a reviewed `report.json` from a default-branch run to `ci/probebox-baseline/report.json`. Remote artifacts, automatic baseline generation and automatic baseline updates are not done.
- **Scan invocation and reports.** The scan runs `probebox scan` with `--config scan.yaml --no-dotenv --results-dir <fresh directory> --baseline <trusted path> --baseline-source <source> --fail-on-regression --fail-on-benign-regression --fail-on-severity high --junit --html --ci-summary`. Edit the configuration path, results directory and gates in the template after review. The ProbeBox exit code decides the check or job status; JUnit, HTML, JSON, Markdown and the CI summary are written to a directory cleared for this run, so reports already tracked in the checkout are never uploaded as this run's evidence: GitHub's prepare step clears `$RUNNER_TEMP/probebox-results` and passes it as a step output to `--results-dir` and the artifact upload, which runs when the scan fails but only after that prepare step succeeded with a non-empty directory. GitLab resolves `PROBEBOX_RESULTS_DIR` (default `results`) against the project directory, rejects paths outside the project or reached through a linked directory, and clears it at the start of every scan job, including skipped ones, using it for `--results-dir`. GitLab artifacts are collected only from the job-owned `probebox-artifacts` directory: the script recreates it empty before validating `PROBEBOX_RESULTS_DIR` and copies this run's reports into it after a scan, so a rejected results path or a skipped job uploads nothing while reports from a scan that ran are kept when it fails. `--repeat` is not part of these templates.
- **GitHub-specific behaviour.** The scan job has only `contents: read`, checks out with `fetch-depth: 0` and `persist-credentials: false`, and calls the official Action with `disable-comment: "true"` so the Job Summary is written without a token; `probebox-reports` is uploaded when the scan fails, provided the results directory step succeeded and its output is non-empty. A separate `probebox-comment` job runs only on `pull_request` events after that job, holds `pull-requests: write`, checks out only `scripts/` from the pinned `ShunyangLiu/probebox` release or commit with `persist-credentials: false`, and runs `python3 -I` on the pinned `scripts/ci_comment.py` with `github.token` to post or update the sticky comment. It never checks out or runs pull-request code and never republishes output produced by the scan job: the comment body is built from fixed fields only — ProbeBox exit code `0`–`3`, the step outcome and a link to this workflow run — while the details stay in the `probebox` job's Job Summary and the `probebox-reports` artifact. A missing or malformed value is replaced by fixed text. Repository secrets are visible to every workflow in the repository and this workflow file can come from the pull request, so neither an `if:` condition nor a separate workflow with restricted triggers is a credential boundary: hold sensitive target credentials in a protected GitHub environment (environment secrets with deployment branch rules limited to protected branches) or in an external trusted system, reachable only from trusted refs. On a fork or with a read-only token the comment job degrades to a warning while the Job Summary, reports and ProbeBox exit code are kept. The template never uses `pull_request_target`.
- **GitLab-specific behaviour.** `init --ci gitlab` writes `.gitlab/ci/probebox.yml` and does not edit `.gitlab-ci.yml`. GitLab does not create merge request pipelines from rules inside an included file, so add `workflow: rules` to the root configuration as well:

  ```yaml
  include:
    - local: .gitlab/ci/probebox.yml

  workflow:
    rules:
      - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
      - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
      - if: '$CI_PIPELINE_SOURCE == "web"'
  ```

  The `probebox-decide` job runs in `.pre`. It computes the change list with `python3 -I` and writes `PROBEBOX_SHOULD_RUN`, `PROBEBOX_REASON` and `PROBEBOX_PATHS_MODE` to a fresh temporary decision file that atomically replaces `probebox-decision.env`, so a checked-in file at that path cannot add variables to the scan job. `probebox-scan` consumes the dotenv artifact, skips only when the decision explicitly says `PROBEBOX_SHOULD_RUN=false` (a missing decision runs the scan), validates and clears `PROBEBOX_RESULTS_DIR` before that decision (so a skipped job uploads no tracked reports), installs the pinned ProbeBox and runs `python3 -I -m probebox.cli scan` in the pinned `python:3.12` image, needs the `test` stage (change `stage:` if your project names it differently) and collects artifacts `when: always` from the job-owned `probebox-artifacts` directory (the JUnit report at `probebox-artifacts/report.junit.xml`), which is recreated empty before validation and receives this run's reports, so a rejected results path uploads nothing. The script exits with the ProbeBox exit code. Mark target credentials as protected CI/CD variables or protected environment secrets so they are exposed only on protected refs; merge request pipelines must not receive them. The template does not post merge request comments.

### `check-target`

`probebox check-target` checks the targets of a configuration before a scan (the layers and exit codes are in the `check-target` section of [cli-and-ci.md](cli-and-ci.md#probebox-check-target)).

- Each target row carries the target's `name` (from the configuration, or an ad-hoc `name=` prefix; `null` when it has none), its `type` and its configuration order in `index`.
- When a required environment variable is missing in an HTTP `request_template`, L1 fails with the fixed reason `missing-environment-variable` and lists the missing variables' **names** in `missing_env`; text output shows them as `L1 error: missing-environment-variable (missing: DIFY_APP_API_KEY)`. A value is never read into the report or printed.
- When a required environment variable is missing in an HTTP target's URL or headers (for example `${DIFY_APP_API_KEY}`), L2 fails with the same fixed reason and `missing_env` names; text output shows them as `L2 error: missing-environment-variable (missing: DIFY_APP_API_KEY)`. The check stops before any network request is made, and a value is never read into the report or printed.
- `check-target` does not load `.env`. Every JSON report carries an `env_note` saying so, and text output prints `Note: check-target does not load .env; export required variables in your shell before running it.` when a variable is missing.
- For plain HTTP targets without `health_url`, L2 sends a single `HEAD` request (no extra requests, no response body read, and never a business `POST`): `2xx` → `ok` (`endpoint-responded`), `405` — or a `501` whose status-line reason phrase explicitly indicates `HEAD` is unsupported (such as stdlib `Unsupported method ('HEAD')`) without listing `HEAD` in `Allow` — → `ok` (`head-not-supported`, reachable while business JSON/SSE protocol remains unverified), `401`/`403` → `failed` (`authentication-failed`), generic `501 Not Implemented` and other non-2xx statuses → `failed` (`unexpected-http-status`), network/DNS/proxy errors → `failed` (`unreachable`), and timeouts → `failed` (`timeout`). Default text output displays the HTTP status code when available and prints an HTTP probe scope note confirming that reachability does **not** verify `request_template` or `response_path`.

---

## 8. What is not covered

These are fixed and are repeated in every report's `limitations`.

- Intent, and what a model would do with what it finds. Findings are clues.
- A server whose package is outside the capability table. It is counted as a gap, never as harmless.
- Combinations across clients, or across situations that do not occur together. A server configured in Cursor is not assumed to be available to a Skill that Claude Code loads, and one kept for a project is not assumed to be available in another.
- Runtime execution of hooks, extensions or plugins (only static configuration is inspected).
- Configuration relocated by an environment variable, servers given only on a command line, and servers declared inside Cursor `settings.json`.
- Directories other than the working directory and `--root`. Parent directories are not searched.
- A stdio server's tools. It is never started.
- Descriptions of a probed server's tools.
- A file that cannot be read without following a link, or that is not in the expected format. It is reported as not scanned, and is not counted as safe.
