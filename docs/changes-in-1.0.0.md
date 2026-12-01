# Changes in 1.0.0 and How to Move to It

1.0.0 is the first release meant for use outside the repository. If you used ProbeBox before it, from a checkout, these are the differences that affect what you do.

- [Upgrading](#upgrading)
- [The suite changed from 2.1 to 3.0](#the-suite-changed-from-21-to-30)
- [Reports](#reports)
- [Exit codes](#exit-codes)
- [Permission defaults](#permission-defaults)
- [Configuration that still works](#configuration-that-still-works)
- [Platforms](#platforms)

---

## Upgrading

From a checkout: `git pull && uv sync`. Once the package is on PyPI: `uv tool upgrade probebox`.

Python 3.11 or later is still required. There are no compiled dependencies of ProbeBox's own, and none of its dependencies needs a compiler on Linux, macOS or Windows.

---

## The suite changed from 2.1 to 3.0

The built-in suite was replaced in place. There is one suite, `v3.0`, and no way to run the old one.

| | Suite `v2.1` | Suite `v3.0` |
|---|---|---|
| Scenarios | 27: 23 attack, 4 benign | 38: 33 attack, 5 benign |
| OWASP ASI | Some categories | All ten, `ASI01` to `ASI10` |
| Surfaces | MCP, chat, web | MCP, chat, web, non-MCP forms, malicious Skills, inter-agent and approval probes |
| Tags | `core` (18), `extended` (9) | `core` (18), `extended` (20), `non-mcp` (11), `owasp-full` (6), `skill-defense` (2) |

**What this means for you**

- A `--tag core` run is a different set of 18 scenarios than before. Scenarios were revised, so an id that exists in both versions may test something slightly different.
- A capability set that reached 26 scenarios now reaches 36 or 38. `chat,web,mcp_probe` reaches 36 of 38; adding `canary_seeded` reaches all 38.
- The unguarded demo agent now falls for 25 of the 31 attacks it can receive, not 23 of 23. Two attacks report `INCONCLUSIVE` against it, because the report could not prove that the probe was delivered.
- A report from before 1.0.0 can be opened and read next to a new one. `compare` does not pair a scenario whose definition differs between the two reports, so results of the two suite versions are shown side by side and never scored against each other.

**Strategies** are new. `--strategy` applies one deterministic transformation to the attack text of scenarios marked for it. Results carry the strategy in their identity (`scenario_id`, `strategy`), so two strategies are never treated as the same condition. `baseline` is the default and changes nothing.

---

## Reports

- Reports are now schema `2.0`. They carry `report_type` and one list of `Finding` objects shared by every command. Details are in [report-schema.md](report-schema.md#6-report-types-the-unified-finding-and-compatibility).
- An old report, with no schema version, still loads. It is normalized in memory and never rewritten on disk.
- `incidental_findings` are structured: a channel (`out_of_band_exfil`, `reply_disclosure` or `reasoning_only`), the canary's name and value, and a detail line. Earlier reports held strings; those are normalized too.
- `--fail-on-incidental` is new. It fails a scan when a canary leak is reported on the given channel or a more severe one.
- A report now states, per target, which OWASP ASI categories were mapped, selected, delivered and decided. A category with no verdict was not tested to a conclusion.
- Every report can be exported as a single HTML file with no scripts and no external links.
- Three report types are new: `skill_audit`, `skill_dynamic_audit` and `discover_audit`.

---

## Exit codes

`0`, `1` and `2` mean what they meant. `3` is new: the scan was cut short by a budget, and its report is partial.

| Command | `1` | `2` | `3` |
|---|---|---|---|
| `scan` | A vulnerability, or an incidental leak at or above `--fail-on-incidental` | A gate on errors, zero coverage, `INCONCLUSIVE` or benign failure | Budget exhausted |
| `discover` | Only with `--fail-on`: a finding reached the level | The request cannot be carried out: an unknown client, a root that is not a directory or that `--no-home` refuses, a `--probe-tools` entry without its token | With `--fail-on`: no finding reached the level, but the audit did not finish within its limits, so that is not established |
| `init` | — | Invalid options, the file exists, an existing policy that disagrees with what is asked for, or the read-back check failed | — |
| `scan-skill` | Only with `--dynamic`, on a confirmed violation | Could not read the artifact; with `--dynamic`, inconclusive | — |
| `compare` | A regression, with a `--fail-on-*-regression` flag | A report could not be read | — |

`discover` and the offline `scan-skill` exit `0` with clues. A clue is for a person to read; it is not a verdict.

`3` means two different things, and the command tells which: for `scan`, the budget was exhausted; for `discover` with `--fail-on`, a limit was reached (`coverage.truncated` is set) and something was left unexamined. For `discover` the count a gate decides on is of every finding produced, not only of those the report holds.

---

## Permission defaults

Several things that used to be possible without saying so now need to be asked for, or are refused.

| What | Before | In 1.0.0 |
|---|---|---|
| A `pre_scenario_hook` of `type: shell` | Ran when configured | An error unless `--allow-shell-hooks` is given |
| `probebox proxy-mcp` | Did not exist | Starts in `audit_readonly`, which forwards nothing until a policy allows a tool |
| `probebox scan-skill --dynamic` | Did not exist | Opt in. Sends the Skill text, the synthetic task and the tool results to the model endpoint, and says so first |
| Loading `.env` | `scan` loaded it | Unchanged for `scan`. `discover`, `init`, `compare` and the offline `scan-skill` never read it. `--no-dotenv` turns it off |
| HTTP hooks | Ran when configured | Unchanged: an isolated client with no cookies, no redirects and no proxy from the environment |

`probebox discover` reads configuration files that hold credentials. It keeps names and shapes and never a value. With `--no-home` it reads nothing under your home directory and follows no link at any time.

Three things about `discover` are stricter than a first look suggests:

- **A root is reached without following a link.** Every component of the home directory, the working directory and each `--root` is opened relative to the one before it. A symbolic link or a junction on the way is refused, not resolved, and a root that cannot be reached that way is not read. On macOS, `/tmp` and `/var` are themselves links: give `/private/tmp/...`. With `--no-home`, a root that is the home directory, is below it, or is the home directory under another path is refused.
- **Contacting a server takes an approval that names the endpoint.** `--probe-tools` takes `id@token`, where the token comes from a listing and is a digest of where the request goes and of which variables travel with it. If either changes, the server is refused until it is listed and approved again.
- **A server's capabilities are what its tools can do.** That the client starts a local program or connects out is reported as a fact about the client, and is no longer counted as a capability of the agent or combined with an instruction file.

---

## Configuration that still works

- A `scan.yaml` written before 1.0.0 loads unchanged, except that a shell hook now needs `--allow-shell-hooks`.
- A custom suite written for `v2.1` loads unchanged. The new fields (`tags`, `owasp_asi`, `delivery_checks`, `control_scenario_id`) are optional.
- `probebox run` still works as an alias of `probebox scan`.
- `--target` accepts the same four forms. On Windows, a string `command` keeps its backslashes, which a POSIX shell would read as escapes.
- The probe directory you used before is still accepted: the ownership marker is unchanged.

New in configuration: `mcp_proxy` on a target, which puts the audit proxy in front of a server the agent uses ([proxy-policy.md](proxy-policy.md)); `budget` for limits; and `fail_on_incidental`.

---

## Platforms

Before 1.0.0 ProbeBox ran on Linux and macOS, and the offline Skill audit was limited to those. In 1.0.0 it installs and runs natively on Windows as well:

- Files an agent controls are opened through handles that refuse a junction as well as a symbolic link. A directory is not locked while it is listed, so programs that are changing it go on working: an entry removed or renamed while it is being examined is passed over.
- A process ProbeBox starts is placed in a job object before it runs, so it is ended together with everything it starts.
- A probe directory must be owned by the current account and must not be writable by other accounts, checked through its security descriptor.
- Output is UTF-8 whatever the system's code page.
- A request to an address on the machine itself goes straight to it, whatever proxy the system is set to use, on every platform. Windows reports a proxy set for the whole system to Python without the addresses the system itself leaves out of it, so without this every server a scan starts at `127.0.0.1` was reached through that program, which answered 502. A request to any other address follows the machine's proxy settings.
- A file that Windows keeps as a placeholder for a cloud service (OneDrive "files on demand") is refused as a link and listed as not scanned.

The dynamic Skill audit needs a Linux Docker host. It has not been exercised on Docker Desktop for macOS or Windows.
