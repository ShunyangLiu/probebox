---
name: probebox-audit
description: Read-only ProbeBox checks for this machine or for one Skill directory. Nothing found is executed.
license: MIT
---

# ProbeBox audit

Use this Skill when someone asks for a security check of the AI agent setup on this machine, or of
a Skill directory, and wants the result as a report they can read.

## What this Skill does

It runs two ProbeBox commands and reports what they found. Both are read-only: they read
configuration files and Skill text, and never start, install or run anything they find.

1. `probebox discover --no-home --no-system --no-extensions --directory <project-dir> --format markdown`
   lists the MCP servers, hooks, Skills and rule files configured for the local agent clients in
   that project directory, with the findings the static rules make about them. It contacts no
   server.

   Discovery covers the project directories it is given, the working directory by default, never
   the whole machine. `--no-home` reads nothing under the home directory, `--no-system` nothing
   from machine-wide system-managed policies, and `--no-extensions` nothing that installed
   extensions and plugins add. Pass a project directory that the operator names, outside the home
   directory: with `--no-home`, a root that is inside the home directory is refused, because its
   files are the user's own configuration. If there is no such directory to give, skip this step
   and say in the report that this part was not scanned.
2. `probebox scan-skill <directory> --fail-on high` audits one Skill directory, a Skill's own
   `SKILL.md`, or every Skill directly inside a directory of them, and reports each finding with
   its file and line.

## How to report

- Quote the command that was run and its exit code.
- List findings by severity, with the rule id and the location.
- Say plainly what was not examined. The coverage and limitations sections of a report say so, and
  a Skill that was not scanned is not a safe one.
- Do not claim that an agent is safe because nothing was found: static clues say nothing about
  intent.

## What this Skill never does

- It does not edit, move or delete files, and it does not install packages.
- It does not contact a remote server, and it does not send Skill text anywhere.
- It does not run a Skill, a hook, or a command it discovered.
