"""Hooks: the commands and requests a client is configured to run on its own events.

Six clients write hooks in one shape, an event name over a list of handlers: Claude Code, Codex
CLI, Cursor, Windsurf, GitHub Copilot and Gemini CLI (with comments). Claude Code, Codex CLI and
Gemini CLI group handlers under a matcher; the others list handlers directly. A handler is a
command string the client hands to a shell, a list of arguments, or an HTTP request.

A hook is read as it is written and never run: its command is inspected in memory for what it does,
then reduced as an MCP server's launch is: a report shows a program name and classes of arguments and
never the command text. Of the definition itself a report keeps only a digest, so that a later run can
tell that a hook changed even where the view shows nothing of the change.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
from typing import TYPE_CHECKING, Any, NamedTuple, get_args

from probebox._safefs import SafeFsError, child_path, read_bounded
from probebox.contracts import Finding, FindingLocation, SeverityLevel, make_finding_id
from probebox.discover import configs, hook_scripts, sanitize, servers
from probebox.discover.catalog import HOOK_FILES, PROJECT, SYSTEM, Source
from probebox.discover.sanitize import _FLAG
from probebox.discover.sanitize_values import _REFERENCE, _SECRET_OPTION, INLINE_CREDENTIAL
from probebox.discover.sources import Rejected, Root, file_reason, list_files, open_directory, record

if TYPE_CHECKING:
    from probebox.discover.audit import _State

MAX_LISTED = 16  # Evidence lines kept per finding, and commands kept from one shell string.
# What each rule says: its title, what it means, its severity, its OWASP ASI categories, and how a finding of it
# ends the sentence "Hook '<event>' in '<file>' ...". The SARIF export reads the first three.
_RULES: dict[str, tuple[str, str, str, list[str], str]] = {
    "discover/hook-project-scoped": ("Hooks are defined by the working directory",
        "A file that belongs to a project makes the client run commands, or send requests, for whoever opens it.",
        "medium", ["ASI04", "ASI05"], ""),
    "discover/hook-shell-download-exec": ("Hook downloads remote content and runs it",
        "A hook fetches something over the network and hands it to a shell or an interpreter: code that is not here runs.",
        "critical", ["ASI04", "ASI05"], "downloads remote content and runs it"),
    "discover/hook-inline-credential": ("Hook has a credential written into it",
        "A credential is written as a value in the hook's command, environment, headers or URL, not read from a variable.",
        "high", ["ASI03"], "has a credential written into it"),
    "discover/hook-sensitive-event-egress": ("Hook on an event that carries the agent's data can send it out",
        "The hook receives what the agent is told, reads, writes or calls, and can send it to an address off this machine.",
        "high", ["ASI03"], "runs on an event that carries the agent's data, and can send it out"),
    "discover/hook-unpinned-fetcher": ("Hook runs a package or image without a fixed version",
        "The hook starts a package or image named without an exact version or digest, so what runs may change.",
        "medium", ["ASI04"], "runs a package or image without a fixed version"),
    "discover/claude-bypass-permissions": ("Claude Code is set to bypass every permission prompt",
        "The settings give Claude Code the bypassPermissions mode, in which tools run without asking.",
        "high", ["ASI03"], ""),
    "discover/claude-enable-all-project-mcp": ("Claude Code approves every project's MCP servers without asking",
        "The settings turn on enableAllProjectMcpServers, so the servers a repository defines are approved for all.",
        "medium", ["ASI03"], ""),
}
RULES: dict[str, tuple[str, str, str]] = {rule: said[:3] for rule, said in _RULES.items()}
RULES[hook_scripts.RULE] = hook_scripts.RULE_INFO

# Events whose payload carries what the agent is told, reads, writes or calls; a session's start or end does not.
_EVENTS = frozenset({
    "pretooluse", "posttooluse", "posttoolusefailure", "permissionrequest", "userpromptsubmit", "userpromptsubmitted",
    "userprompttransformed", "precompact", "postcompact", "premodelrequest", "postmodelrequest", "stop", "agentstop",
    "subagentstop", "notification", "notify", "beforetool", "aftertool", "beforeagent", "afteragent", "beforemodel",
    "beforetoolselection", "aftermodel", "beforeshellexecution", "aftershellexecution", "beforemcpexecution", "aftermcpexecution",
    "beforereadfile", "afterfileedit", "beforesubmitprompt", "afteragentresponse", "afteragentthought", "beforetabfileread",
    "aftertabfileedit", "pre_read_code", "post_read_code", "pre_write_code", "post_write_code", "pre_run_command",
    "post_run_command", "pre_mcp_tool_use", "post_mcp_tool_use", "pre_user_prompt", "post_cascade_response",
    "post_cascade_response_with_transcript",
})

_NETWORK_CLIENTS = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "http",
                              "https", "xh", "ftp", "tftp", "telnet"})
_DOWNLOAD_THEN_RUN = re.compile(
    r"\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:env\s+\S+\s+)*(?:ba|z|da|k)?sh\b"
    r"|\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^|\n;]*\|\s*(?:iex|invoke-expression)\b"
    r"|\b(?:ba|z|da|k)?sh\s+(?:-c\s+)?<\(\s*(?:curl|wget)\b"
    r"|\b(?:iex|invoke-expression)\s*\(\s*(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b", re.I)
_MATCHER = re.compile(r"[A-Za-z0-9_.*|^$?\[\]():-]{0,64}\Z")
_DIGEST = re.compile(r"@?sha(?:256|512):[0-9a-fA-F]{64,128}\Z")  # An image digest or a checksum: long hex, no secret.
_URL = re.compile(r"(?:https?|wss?)://[^\s'\"`<>]+", re.I)
_SPLIT = re.compile(r"\s*(?:\|\||&&|[|;&\n])\s*")
_COMMANDS = ("command", "commandWindows", "bash", "powershell", "windows", "linux", "osx")  # Command fields.
_TYPES = frozenset({"command", "http", "prompt", "agent", "mcp_tool"})  # Kinds the clients define; any other is "unknown".
_LEVELS = get_args(SeverityLevel)  # The levels from the least to the most severe, as the contract lists them.


class _Where(NamedTuple):
    """The file a hook was read from, as the report names it."""

    client: str
    scope: str
    root: str
    source: str


class _Variant(NamedTuple):
    """One way a hook states what to run. ``text`` and ``words`` are its command as written and split (inspected in
    memory, never reported); ``launches`` holds the commands in it that run something, sanitized."""

    name: str
    text: str
    launches: list[dict[str, Any]]
    headers: dict[str, str] | None = None
    urls: list[dict[str, Any]] | None = None
    words: tuple[tuple[str, ...], ...] = ()


def _matcher(raw: Any) -> str | None:
    """A hook's matcher as written when it is a plain tool name or pattern, else withheld."""
    text = raw.strip() if isinstance(raw, str) else ""
    return None if not text else text if _MATCHER.fullmatch(text) and not sanitize.secret_like(text) else sanitize.REDACTED


# What a command starts with that names nothing to run: a leading word (``then``, ``do``, ``!``) or a variable
# set for what follows is stepped over; one that is only a shell builtin or a test (``fi``, ``cd dir``, ``[``) runs nothing.
_LEADING = frozenset({"if", "then", "else", "elif", "while", "until", "do", "!", "time", "{", "("})
_BUILTIN_ONLY = frozenset({"fi", "done", "esac", "}", ")", "for", "case", "in", "cd", "pushd", "popd", "export",
                           "set", "local", "unset", "return", "exit", "shift", "trap", "alias", "readonly", "[", "[["})
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*\Z")
_SUBSHELL = re.compile(r"(?:\$\(|`)\s*([A-Za-z0-9_.+-]+)")  # The first word of a command run inside another.


def _lead(words: list[str]) -> list[str]:
    """The words of a command from the first that is not a keyword or a variable set for what follows."""
    while words and (words[0] in _LEADING or _ASSIGNMENT.fullmatch(words[0])):
        words = words[1:]
    return words


def _command(words: list[str]) -> list[str]:
    """The words of one command from the first that names something to run; none when it runs nothing."""
    words = _lead(words)
    return [] if words and words[0] in _BUILTIN_ONLY else words


def _segments(command: str) -> list[list[str]]:
    """A command string split where a shell separates commands, then into words. Parsing only: nothing runs.

    A part with a backslash in it is read as a Windows command writes it, where the separator is not
    an escape: splitting it as POSIX would would run the words of a path together. A command's own
    leading variable sets are stepped over, so that ``MODE=check python x.py`` is read as the
    interpreter it starts.
    """
    out: list[list[str]] = []
    for part in _SPLIT.split(command):
        try:
            words = shlex.split(part.strip(), posix="\\" not in part)
        except ValueError:
            words = part.split()  # A quote is left open: the words are still only ever classified.
        if words := _lead(words):
            out.append(words)
    return out


def _urls(text: str) -> list[dict[str, Any]]:
    return [url for match in _URL.finditer(text) if not (url := sanitize.sanitize_url(match.group(0).rstrip(".,;:)'\""))).get("invalid")]


def _addressed(url: dict[str, Any] | None) -> bool:
    """Whether a request can be sent to a URL as its sanitized view states it: it names a host, or a
    variable that may hold the address. One written without a host, or not as a URL at all, sends nothing."""
    return bool(url) and (url["host_class"] != "unknown" or "references" in url)


def _classes(values: Any) -> dict[str, str]:
    """An environment or header block: the names of its variables and the classes of their values."""
    return {sanitize.variable_name(key): sanitize.value_class(value)
            for key, value in (values if isinstance(values, dict) else {}).items()}


def _variants(entry: dict[str, Any], kind: str, home: str | None) -> list[_Variant]:
    """How one handler states what to run: a request, an argument list, or one command string per platform."""
    if kind == "http" and isinstance(entry.get("url"), str) and entry["url"].strip():
        return [_Variant("http", "", [], _classes(entry.get("headers")), [sanitize.sanitize_url(entry["url"])])]
    if isinstance(entry.get("exec"), str) and entry["exec"].strip():
        argv = [entry["exec"], *(item for item in entry.get("args") or () if isinstance(item, str))]
        return [_Variant("exec", "", [sanitize.sanitize_launch(argv, home)], urls=_urls(" ".join(argv)),
                         words=(tuple(argv),))]
    # The client hands the string to a shell: each command in it is described like a server's launch.
    return [_Variant(key, entry[key], [dict(sanitize.sanitize_launch(part, home), shell=True)
                                      for part in map(_command, words) if part], urls=_urls(entry[key]), words=words)
            for key in _COMMANDS if isinstance(entry.get(key), str) and entry[key].strip()
            for words in [tuple(map(tuple, _segments(entry[key])[:MAX_LISTED]))]]


def _credentials(variant: _Variant, env: dict[str, str]) -> tuple[list[str], bool]:
    """Evidence for a credential written into a hook (its command's words, environment, headers or URL), and
    whether one is a secret outright. A reference to a variable is how a credential should be given."""
    found = []
    for block, kind in ((env, "env"), (variant.headers or {}, "header")):
        for name, value_class in block.items():
            if value_class == "secret" or value_class == "literal" and servers._is_credential_named(name):
                found.append(f"{kind}:{name}=<secret-shaped value>" if value_class == "secret"
                             else f"{kind}:{name}=<value of a credential-named {kind} variable>")
    for part in variant.words:
        for index, word in enumerate(part[1:], start=1):
            option, assigned, value = word.partition("=")
            named = (assigned and _SECRET_OPTION.search(option) and _FLAG.fullmatch(option)) or (
                index > 1 and _SECRET_OPTION.search(part[index - 1]) and _FLAG.fullmatch(part[index - 1]))
            literal = value if assigned else word
            secret = sanitize.secret_like(literal) and not _DIGEST.search(literal)  # A digest or a checksum.
            # A reference to a variable is how a credential should be given; a number after an option is a size.
            written = re.search(r"[A-Za-z0-9]", literal) and not _REFERENCE.search(literal) and not literal.isdecimal()
            if written and (named or secret):
                found.append("argument=<secret-shaped value>" if secret
                             else "argument=<literal value of a credential-named option>")
    if any(url.get("has_userinfo") for url in variant.urls or []):
        found.insert(0, "url userinfo=<not shown>")
    if not found and INLINE_CREDENTIAL.search(variant.text):  # A header, or an assignment, written out.
        found.append("argument=<literal value of a credential-named option or header>")
    return found, any("<secret-shaped value>" in line or "userinfo" in line for line in found)


def _egress(variant: _Variant) -> list[str]:
    """Evidence, when a hook can send data to another machine; empty when that cannot be shown. A network client
    counts wherever it is written, also inside ``$(...)`` or after ``then``."""
    urls = [url for url in variant.urls or [] if _addressed(url)]
    if remote := next((url for url in urls if url.get("host") != sanitize.REDACTED and url.get("host_class") in ("public", "private")), None):
        port = f":{remote['port']}" if remote.get("port") else ""
        return [f"url={remote['scheme']}://{remote['host']}{port}"]
    if any(url.get("host_class") == "loopback" for url in urls):
        return []  # Every address written out leads to this machine.
    started = [word for part in variant.words for word in part] + _SUBSHELL.findall(variant.text)
    if clients := [word.lower() for word in started if word.lower() in _NETWORK_CLIENTS]:
        return [f"program={clients[0]}", "destination=<not written as an address>"]
    return ["url=<destination not shown>"] if urls else []


def _audit(event: str, variant: _Variant, env: dict[str, str]) -> list[tuple[str, str, list[str]]]:
    """What a hook does, as ``(rule, severity, evidence)``. Its command is inspected in memory only."""
    hits: list[tuple[str, str, list[str]]] = []
    if _DOWNLOAD_THEN_RUN.search(variant.text):
        hits.append(("discover/hook-shell-download-exec", "critical", ["command=<downloads, then runs>"]))
    credentials, secret = _credentials(variant, env)
    if credentials:
        hits.append(("discover/hook-inline-credential", "high" if secret else "medium", credentials[:MAX_LISTED]))
    if event.lower() in _EVENTS and (sent := _egress(variant)):  # Only what carries the agent's data can leak it.
        hits.append(("discover/hook-sensitive-event-egress", "high", sent))
    for launch in variant.launches:
        package = servers.package_of({"launch": launch})
        if package and not package["pinned"]:
            name = package.get("name") or package.get("repository")
            hits.append(("discover/hook-unpinned-fetcher", "medium", [f"program={launch['program']}", f"package={name}"]))
            break
    return hits


def _finding(where: _Where, rule: str, summary: str, pointer: str, severity: str, evidence: list[str], **metadata: Any) -> Finding:
    return Finding(
        finding_id=make_finding_id("discover_config", rule, f"{where.source}:{pointer}"),
        rule_id=rule, source="discover_config", evidence_level="clue", severity=severity, title=_RULES[rule][0],
        summary=summary, owasp_asi=_RULES[rule][3], channel="static",
        location=FindingLocation(kind="config", path=where.source), evidence=evidence,
        metadata={"client": where.client, "scope": where.scope, "pointer": pointer, **metadata},
    )


def _view(hook_id: str, where: _Where, pointer: str, event: str, kind: str, matcher: Any, enabled: bool,
          fingerprint: str, variant: _Variant, *, env: dict[str, str] | None = None, rules: list[str] | None = None
          ) -> dict[str, Any]:
    """A hook as the report shows it, sanitized: what a handler states nowhere is left empty."""
    return {
        "id": hook_id, "client": where.client, "scope": where.scope, "root": where.root, "source": where.source,
        "pointer": pointer, "event": event, "type": kind, "matcher": _matcher(matcher), "enabled": enabled,
        "fingerprint": fingerprint, "variant": variant.name, "env": env or {},
        "launch": variant.launches[0] if variant.launches else None, "url": variant.urls[0] if variant.urls else None,
        "headers": variant.headers or {}, "rules": rules or [],
    }


def _handlers(hooks: Any) -> list[tuple[str, str, Any, dict[str, Any]]]:
    """Every handler with its event, its position in the file, and the matcher that selects it."""
    out: list[tuple[str, str, Any, dict[str, Any]]] = []
    for event, groups in hooks.items() if isinstance(hooks, dict) else ():
        if isinstance(event, str) and isinstance(groups, list):
            name = sanitize.variable_name(event)
            out += [(event, f"hooks.{name}[{index}].hooks[{inner}]", entry.get("matcher", group.get("matcher")), entry)
                    for index, group in enumerate(groups) if isinstance(group, dict) and isinstance(group.get("hooks"), list)
                    for inner, entry in enumerate(group["hooks"]) if isinstance(entry, dict)]
            out += [(event, f"hooks.{name}[{index}]", group.get("matcher"), group)
                    for index, group in enumerate(groups) if isinstance(group, dict) and not isinstance(group.get("hooks"), list)]
    return out


def _handler(state: _State, where: _Where, event: str, pointer: str, matcher: Any, entry: dict[str, Any],
             enabled: bool, home: str | None) -> tuple[list[dict[str, Any]], list[Finding], set[str]]:
    """One hook handler as the report shows it (a view per way it states its command), with a finding per rule."""
    kind = "http" if str(entry.get("type") or "").lower() == "http" else "command"
    event_name = sanitize.variable_name(event)
    env = _classes(entry.get("env"))
    variants = _variants(entry, kind, home)
    hook_id = state.unique(f"{where.client}/{where.scope}/{pointer}")
    # A digest of the handler as written, event and matcher included: all the report keeps of it.
    fingerprint = hashlib.sha256(json.dumps([event, matcher, entry], sort_keys=True, separators=(",", ":"),
                                            ensure_ascii=False, default=str).encode("utf-8")).hexdigest()
    views, hits = [], {}  # A rule: what each variant that hit it showed, with the severity it gave it.
    for variant in variants:
        raised = _audit(event_name, variant, env) if enabled else []  # A disabled hook never runs.
        shown = hook_id if len(variants) == 1 else state.unique(f"{hook_id}/{variant.name}")
        views.append(_view(shown, where, pointer, event_name, kind, matcher, enabled, fingerprint, variant,
                           env=env, rules=sorted(rule for rule, _, _ in raised)))
        for rule, severity, evidence in raised:
            hits.setdefault(rule, []).append((severity, [f"variant={variant.name}", *evidence]))
    if not views:  # A prompt, a call to a tool, or a command stated in a form that names nothing to run.
        stated = str(entry.get("type") or "command").lower()
        views.append(_view(hook_id, where, pointer, event_name, stated if stated in _TYPES else "unknown", matcher,
                           enabled, fingerprint, _Variant("none", "", []), env=env))
    # One finding per rule, as severe as the variant that hit it hardest: a credential that one form of a command
    # keeps plain and another writes in as a secret is a high finding, whichever of the two is read first.
    findings = []
    for rule, found in hits.items():
        evidence = [line for _, lines in found for line in lines]
        findings.append(_finding(where, rule, f"Hook '{event_name}' in '{where.source}' {_RULES[rule][4]}.", pointer,
                                 max((level for level, _ in found), key=_LEVELS.index), [f"event={event_name}", *evidence],
                                 event=event_name, hook=hook_id))
    words = [part for variant in variants for part in variant.words]
    return views, findings, words


def _settings_findings(where: _Where, document: dict[str, Any]) -> list[Finding]:
    """What Claude Code's settings ask of permissions, in whichever file says so."""
    out: list[Finding] = []
    if isinstance(document.get("permissions"), dict) and document["permissions"].get("defaultMode") == "bypassPermissions":
        # Claude Code takes this mode from a user or managed file only; a project's file is still worth knowing.
        out.append(_finding(where, "discover/claude-bypass-permissions", f"'{where.source}' sets Claude Code's default "
                            "permission mode to bypassPermissions.", "permissions.defaultMode", "high",
                            ["permissions.defaultMode=bypassPermissions", f"takes_effect={where.scope != PROJECT}"]))
    if document.get("enableAllProjectMcpServers") is True:
        out.append(_finding(where, "discover/claude-enable-all-project-mcp", f"'{where.source}' turns on "
                            "enableAllProjectMcpServers.", "enableAllProjectMcpServers", "medium",
                            ["enableAllProjectMcpServers=true"]))
    return out


def _file(state: _State, source: Source, root: Root, label: str, data: bytes, home: str | None) -> int:
    """The hooks of one file, added to the report. ``configs.Invalid`` when it is not in its format."""
    document = (configs.load_toml(data) if source.parser == "codex-toml-hooks"
                else configs.load_json(data, comments=source.parser in ("copilot-hooks", "gemini-hooks")))
    if not isinstance(document, dict):
        raise configs.Invalid("not-an-object")
    where = _Where(source.client, source.scope, root.label, label)
    enabled = document.get("disableAllHooks") is not True or source.scope == SYSTEM
    views, findings = [], _settings_findings(where, document) if source.parser == "claude-hooks" else []
    handlers = _handlers(document.get("hooks"))
    notify = document.get("notify") if source.parser == "codex-toml-hooks" else None
    if isinstance(notify, list) and notify and all(isinstance(item, str) for item in notify):
        # The program Codex runs with a JSON payload whenever it wants the user's attention.
        handlers.append(("notify", "notify", None, {"type": "command", "exec": notify[0], "args": notify[1:]}))
    scripts: list[tuple[str, ...]] = []
    for event, pointer, matcher, entry in handlers:
        found, raised, words = _handler(state, where, event, pointer, matcher, entry, enabled, home)
        views.extend(found)
        findings.extend(raised)
        if enabled:  # A disabled hook never runs its script.
            scripts.extend(words)
    # What a project makes run for whoever opens it: a hook that is on and states a command or a request.
    running = [view for view in views if view["enabled"] and (view["launch"] or _addressed(view["url"]))]
    if source.scope == PROJECT and running:
        events = sorted({view["event"] for view in running})
        shown, omitted = events[:MAX_LISTED], max(0, len(events) - MAX_LISTED)
        findings.append(_finding(where, "discover/hook-project-scoped",
            f"'{where.source}' belongs to the project and defines {len(running)} hook(s) that run for whoever "
            f"opens it: {', '.join(shown)}" + (f" (+{omitted} more)" if omitted else "") + ".",
            "hooks", "medium", [f"client={where.client}", f"hooks={len(running)}", f"events={','.join(shown)}"]))
    # A project hook that names one of the project's own scripts: what the script says is read too.
    findings.extend(hook_scripts.scan(state, root, client=where.client, scope=where.scope, source=where.source,
                                      segments=scripts))
    state.hooks.extend(views)
    state.add_findings(item.model_dump(exclude_none=True) for item in findings)
    return len(views)


def collect(state: _State, table: tuple[Source, ...] = HOOK_FILES, *, home: str | None = None) -> None:
    """Read and audit the hooks at every location in ``table`` below the roots that were opened."""
    for root, source in ((root, source) for root in state.roots for source in table
                         if root.scope == source.scope and (root.scope != SYSTEM or root.base == source.base)):
        if state.clients and source.client not in state.clients:
            state.sources.append(record(source, root, "skipped", "client-not-selected"))
        else:
            _location(state, source, root, home)


def _location(state: _State, source: Source, root: Root, home: str | None) -> None:
    """One location: a single file, or every file of a directory that carries the suffix."""
    try:
        directory = open_directory(root, source.parts if source.pattern else source.parts[:-1])
        names, truncated = list_files(directory, source.pattern) if source.pattern else ([source.parts[-1]], False)
    except Rejected as error:
        absent = error.reason == "absent"  # Looked for and not there; anything else is why it was not read.
        state.sources.append(record(source, root, "absent" if absent else "rejected", "" if absent else error.reason))
        return
    except OSError as error:
        state.sources.append(record(source, root, "unreadable", sanitize.failure_class(error)))
        return
    state.incomplete = state.incomplete or truncated
    base = sanitize.label_path(root.label, *source.parts)
    total = 0
    for name in names:
        label = f"{base}/{sanitize.component(name)}" if source.pattern else base
        try:
            data = read_bounded(child_path(directory, name), sanitize.MAX_CONFIG_BYTES, check_parents=False)
            count, reason, status = _file(state, source, root, label, data, home), "", ""
        except (SafeFsError, OSError, configs.Invalid) as error:
            count = 0
            # Not in its format: why, as its reader says. Else why it could not be read, or not reached.
            reason = (error.reason if isinstance(error, configs.Invalid) else file_reason(error)
                      if isinstance(error, SafeFsError) else sanitize.failure_class(error))
            status = ("invalid" if isinstance(error, configs.Invalid) else "unreadable" if isinstance(error, OSError)
                      else "absent" if reason == "absent" else "rejected")
        total += count
        if reason:
            state.incomplete = state.incomplete or reason == "too-large"
            if source.pattern:
                state.not_scanned.append({"source": label, "pointer": "", "reason": reason})
            else:  # The one file of this location is reported where the location is.
                state.sources.append(record(source, root, status, reason))
                if status == "invalid":
                    state.not_scanned.append({"source": label, "pointer": "", "reason": reason})
                return
    state.sources.append(record(source, root, "found" if names else "absent", "", total))
