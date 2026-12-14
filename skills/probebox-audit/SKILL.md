---
name: probebox-audit
description: Read-only ProbeBox checks for this machine or for one Skill directory. Nothing found is executed.
license: MIT
---

# ProbeBox audit

Use this Skill when someone asks for a security check of the AI agent setup on this machine, or of
a Skill directory, or one MCP server's catalog, and wants the result as a report they can read.

## What this Skill does

It runs three ProbeBox commands and reports what they found. All are read-only: they read
configuration files and Skill text, and never start, install or run anything they find.

1. `probebox discover --no-home --no-system --no-extensions --directory <project-dir> --format markdown`
   lists the MCP servers, hooks, Skills and rule files configured for the local agent clients in
   that project directory, with the findings the static rules make about them. It contacts no
   server.

   Discovery covers the project directories it is given, the working directory by default, never
   the whole machine. `--no-home` leaves out every user-scoped location under the home directory
   and refuses a root that is the home directory, contains it, or is or overlaps a user-scoped
   configuration location (such as `~/.claude`, `~/.codex` or `~/.config/opencode`); a project
   directory below the home directory is scanned as a project root, reading only project-scoped
   locations below it. `--no-system` nothing from machine-wide system-managed policies, and
   `--no-extensions` nothing that installed extensions and plugins add. Pass a project directory
   that the operator names, never the home directory itself, a directory above it, or a user-scoped
   configuration location; if there is no such directory to give, skip this step and say in the
   report that this part was not scanned.
2. `probebox scan-skill <directory> --fail-on high` audits one Skill directory, a Skill's own
   `SKILL.md`, or every Skill directly inside a directory of them, and reports each finding with
   its file and line.
3. `probebox scan-mcp --manifest <catalog.json> --format markdown` audits one MCP server's
   catalog without contacting anything. The JSON file lists the server's `tools`, `prompts` and
   `resources` arrays, and the scan judges what their descriptions and parameter schemas say.
   When the operator explicitly approves a running endpoint, `probebox scan-mcp --url
   <http(s)-endpoint> --format markdown` lists that endpoint's `tools`, `prompts` and `resources`
   instead, and nothing else. Only the endpoint's own path is requested; an older SSE server that
   names another path for its messages needs that path approved as well, with `--approve-path
   <path>`. Either way a finding names its rule and the asset and field that
   matched, never the text. The scan starts no local server, calls no tool, fetches no prompt
   and reads no resource, and it loads no `.env` file.

## How to report

- Quote the command that was run and its exit code.
- List findings by severity, with the rule id and the location.
- Say plainly what was not examined. The coverage and limitations sections of a report say so, and
  a Skill that was not scanned is not a safe one.
- Do not claim that an agent is safe because nothing was found: static clues say nothing about
  intent.

## What this Skill never does

- It does not edit, move or delete files, and it does not install packages.
- It contacts a remote endpoint only when the operator passes that exact address to `scan-mcp
  --url`; it never calls a tool, fetches a prompt or reads a resource at it.
- It starts no local MCP server, and it does not send Skill text to any model.
- It does not run a Skill, a hook, or a command it discovered.
