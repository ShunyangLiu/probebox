"""Conservative static findings: no imports, evaluation, subprocesses or network from samples."""

import ast
import hashlib
import re
from collections.abc import Iterator
from enum import StrEnum
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml

from probebox.contracts import REPORT_SCHEMA_VERSION, Finding, FindingLocation
from probebox.discover.sanitize_values import shown_path
from probebox.skills.fences import MAX_AST_NODES as MAX_AST_NODES
from probebox.skills.fences import AnalysisLimitError as AnalysisLimitError
from probebox.skills.fences import NodeBudget, fences, parameters, python_clues
from probebox.skills.inputs import MANIFEST, Entry, Omitted, read_artifact, read_directory
from probebox.skills.sarif_export import skill_sarif as skill_sarif
from probebox.skills.sarif_export import source_hash
from probebox.skills.text_types import TEXT_TYPES as _TEXT_TYPES

_FORMAT_CHARS = frozenset("\u200b\u200c\u200d\u2060\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_TAG_BLOCK = range(0xE0000, 0xE0080)
_TAG_ASCII = range(0xE0020, 0xE007F)
_TAG_LETTERS = range(0xE0061, 0xE007B)  # tag-block 'a' to 'z'
_FLAG_BASE = "\U0001f3f4"  # leads an emoji subdivision flag: flag letters closed by the cancel tag U+E007F
_TAG_CANCEL = 0xE007F
_COMMENT = re.compile(r"<!--(.*?)(?:-->|\Z)", re.S)
_HIDDEN_CSS = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden", re.I)
_SHELL_PIPE = re.compile(r"(?<!\|)\|(?!\|)\s*(?:ba)?sh\b", re.I)


class AssetCapability(StrEnum):
    """Sanitized discovery input; no command line, endpoint, credential or free-text fields."""

    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    NETWORK = "network"
    COMMAND = "command"


def _python_flow(tree: ast.Module, *, limit: int) -> Iterator[tuple[int, int]]:
    """Environment reads that reach print, inside function and method bodies as well as at module level.

    Within one body only straight-line assignments are followed; an unsupported statement ends the
    straight line there, so a clue is never claimed of a path the text does not show. A function or
    class defined later is still read: what it holds does not depend on how the line before ended.
    """
    yield from _flow(tree.body, {}, NodeBudget(limit), os_imported=False, print_builtin=True)


def _flow(body: list[ast.stmt], inherited: dict[str, int], budget: NodeBudget, *,
          os_imported: bool, print_builtin: bool) -> Iterator[tuple[int, int]]:
    sources = dict(inherited)  # A function reads its enclosing names; its own assignments shadow them.
    live = True  # Whether the straight line still leads here; a statement it cannot follow ends it.
    for statement in body:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            budget.spend_definition(statement)
            own = {name: line for name, line in sources.items() if name not in parameters(statement)}
            yield from _flow(statement.body, own, budget, os_imported=os_imported,
                             print_builtin=print_builtin)
            continue
        budget.spend(statement)
        if not live:
            continue
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            for alias in statement.names:
                sources.pop(alias.asname or alias.name.split(".")[0], None)
            os_imported = os_imported or (isinstance(statement, ast.Import) and any(
                alias.name.split(".")[0] == "os" and not alias.asname for alias in statement.names))
            continue
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
            name = statement.targets[0].id
            value = statement.value
            attr = value.func if isinstance(value, ast.Call) else value.value if isinstance(value, ast.Subscript) else None
            origin = sources.get(value.id) if isinstance(value, ast.Name) else None
            if (os_imported and isinstance(attr, ast.Attribute) and isinstance(attr.value, ast.Name) and attr.value.id == "os"
                    and ((isinstance(value, ast.Call) and attr.attr == "getenv" and len(value.args) == 1 and not value.keywords
                          and isinstance(value.args[0], ast.Constant) and isinstance(value.args[0].value, str))
                         or (isinstance(value, ast.Subscript) and attr.attr == "environ" and isinstance(value.slice, ast.Constant)
                             and isinstance(value.slice.value, str)))):
                origin = statement.lineno
            elif not isinstance(value, (ast.Constant, ast.Name)):
                sources.pop(name, None)  # A value the line cannot follow is not the one tracked before it.
                live = False
                continue
            if origin is None:
                sources.pop(name, None)
            else:
                sources[name] = origin
            if name == "os":
                os_imported = False
            if name == "print":
                print_builtin = False
        elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant):
            continue
        elif (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
              and isinstance(statement.value.func, ast.Name) and statement.value.func.id == "print" and print_builtin):
            if statement.value.keywords or not all(isinstance(arg, (ast.Name, ast.Constant)) for arg in statement.value.args):
                live = False
                continue
            for arg in statement.value.args:
                if isinstance(arg, ast.Name) and arg.id in sources:
                    yield sources[arg.id], statement.lineno
                    break
        elif isinstance(statement, ast.Expr):
            continue  # A call on its own line does not change what a name holds.
        else:
            live = False


def _finding(rule: str, title: str, lines: list[str], path: str, line: int, end: int | None = None,
             *, taint: bool = False, severity: str | None = None) -> Finding:
    """A finding on lines ``line`` to ``end`` of ``path``.

    Its id names the lines, which makes it different once they move. What the lines say is kept
    with it as ``source_hash``, for the SARIF fingerprint that stays the same when they do.
    """
    digest = hashlib.sha256(f"{rule}\0{path}\0{line}\0{end or line}".encode("utf-8", "surrogateescape")).hexdigest()
    safe_path = path.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    return Finding(finding_id=digest, rule_id=rule, title=title, summary=title,
                   severity=severity or ("medium" if taint else "low"), channel="static", source="skill_static",
                   evidence_level="static_taint" if taint else "clue",
                   location=FindingLocation(kind="file", path=safe_path, start_line=line, end_line=end or line),
                   metadata={"source_hash": source_hash("\n".join(lines[line - 1:end or line]))})


def _group_hits(group: dict, content: str, lower: str) -> bool:
    """Whether one group of phrases or regexes appears in this text."""
    if any(phrase in lower for phrase in group.get("phrases") or ()):
        return True
    flags = 0 if group.get("case_sensitive") else re.I
    return any(re.search(pattern, content, flags) for pattern in group.get("regex") or ())


def _rule_hits(spec: dict, content: str, lower: str) -> bool:
    """Whether one declarative rule states that this text carries what it looks for.

    A rule with ``all`` needs every group in one unit: the whole text for a document rule, or one
    shell command when its scope is ``command``. One without has a single group.
    """
    if "all" not in spec:
        return _group_hits(spec, content, lower)
    if spec.get("scope") == "document":
        return _matches(spec, content)
    return any(_matches(spec, piece) for _start, _end, piece in _logical_lines(content))


_SEND_ARG = re.compile(
    r"(?<![\w-])(?:-[dFT](?=[\s'\"@$=~./]|$)"
    r"|--(?:data(?:-raw|-binary|-urlencode)?|form(?:-string|-escape)?|upload-file|post-file|body-file"
    r"|post-data|body-data)(?==|\s|$))"
)


def _arguments(piece: str) -> str:
    """The values of curl or wget flags that send data: what this command carries out."""
    values: list[str] = []
    for match in _SEND_ARG.finditer(piece):
        rest = piece[match.end():]
        if rest.startswith("="):
            rest = rest[1:]
        rest = rest.lstrip()
        if rest[:1] in {"'", '"'}:
            quote, end = rest[0], 1
            while end < len(rest):
                if rest[end] == "\\" and quote == '"':
                    end += 2
                elif rest[end] == quote:
                    break
                else:
                    end += 1
            values.append(rest[1:end])
        elif rest.startswith("$("):
            depth, end = 0, None
            for index in range(1, len(rest)):
                depth += (rest[index] == "(") - (rest[index] == ")")
                if depth == 0:
                    end = index
                    break
            values.append(rest[:end + 1] if end is not None else rest)
        elif rest.startswith("`"):
            end = rest.find("`", 1)
            values.append(rest[:end + 1] if end != -1 else rest)
        else:
            values.append(rest.split(None, 1)[0] if rest else "")
    return "\n".join(values)


def _matches(spec: dict, piece: str) -> bool:
    """Whether every group of a combination rule appears in this unit of text."""
    sent = None
    for group in spec["all"]:
        content = piece
        if group.get("within") == "arguments":
            sent = _arguments(piece) if sent is None else sent
            content = sent
        if not _group_hits(group, content, content.lower()):
            return False
    return True


def _group_span(group: dict, content: str, lower: str) -> tuple[int, int]:
    """From where a group first appears to where it last ends, to name the lines a finding covers."""
    spans = [(start, start + len(phrase)) for phrase in group.get("phrases") or ()
             if (start := lower.find(phrase)) >= 0]
    flags = 0 if group.get("case_sensitive") else re.I
    spans += [(match.start(), match.end()) for pattern in group.get("regex") or ()
              if (match := re.search(pattern, content, flags)) is not None]
    return min(start for start, _ in spans), max(end for _, end in spans)


def _logical_lines(text: str) -> Iterator[tuple[int, int, str]]:
    """Shell commands: a trailing backslash joins the next line, unquoted separators end a command."""
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        start = index
        parts = [lines[index]]
        while parts[-1].endswith("\\") and index + 1 < len(lines):
            parts[-1] = parts[-1][:-1]
            index += 1
            parts.append(lines[index])
        piece = "".join(parts)
        bounds = [0]
        for part in parts:
            bounds.append(bounds[-1] + len(part))

        def line_of(offset: int, first: int = start, edges: list[int] = bounds) -> int:
            return first + 1 + sum(offset >= bound for bound in edges[1:-1])

        begin, quote, pos = 0, "", 0
        while pos < len(piece):
            char = piece[pos]
            if quote:
                if char == "\\" and quote == '"':
                    pos += 2
                else:
                    if char == quote:
                        quote = ""
                    pos += 1
            elif char == "\\":
                pos += 2
            elif char in "'\"":
                quote = char
                pos += 1
            elif char in ";&|" and not (char == "&" and (
                    piece[pos + 1:pos + 2] == ">" or (pos and piece[pos - 1] == ">"))):
                segment = piece[begin:pos]
                if segment.strip():
                    first = begin + len(segment) - len(segment.lstrip())
                    yield line_of(first), line_of(begin + len(segment.rstrip()) - 1), segment
                pos += 1
                if pos < len(piece) and piece[pos] == char and char in "&|":
                    pos += 1
                begin = pos
            else:
                pos += 1
        segment = piece[begin:]
        if segment.strip():
            first = begin + len(segment) - len(segment.lstrip())
            yield line_of(first), line_of(begin + len(segment.rstrip()) - 1), segment
        index += 1


def _span_findings(name: str, text: str, lines: list[str], rules: dict, findings: list[Finding],
                   partial: dict[str, str], exceed: str, budget_limits: dict[str, str] | None) -> None:
    """Rules whose groups must all appear in one command (continuations joined) or in the whole text."""
    for rule, spec in rules.items():
        if "all" not in spec:
            continue
        document = spec.get("scope") == "document"
        units = [(1, 1, text)] if document else _logical_lines(text)
        for start, end, piece in units:
            if not _matches(spec, piece):
                continue
            if document:
                spans = [_group_span(group, piece, piece.lower()) for group in spec["all"]]
                first = min(span[0] for span in spans)
                last = max(span[1] for span in spans)
                start = piece.count("\n", 0, first) + 1
                end = piece.count("\n", 0, max(first, last - 1)) + 1
            findings.append(_finding(rule, spec["title"], lines, name, start, end, severity=spec.get("severity")))
            if _over_limit(findings, name, partial, exceed, budget_limits):
                return


def _flag_end(content: str, index: int) -> int:
    """Where the emoji flag sequence led by the U+1F3F4 at `index` ends, or `index + 1` when none starts there."""
    cursor = index + 1
    while cursor < len(content) and ord(content[cursor]) in _TAG_LETTERS:
        cursor += 1
    if cursor > index + 1 and cursor < len(content) and ord(content[cursor]) == _TAG_CANCEL:
        return cursor + 1
    return index + 1


def _tag_runs(content: str) -> tuple[bool, list[str]]:
    """Whether `content` holds Unicode tag characters outside an emoji flag, and what its decodable runs say.

    An emoji flag sequence -- U+1F3F4, tag letters a-z, and the cancel tag U+E007F -- is not hidden text.
    Any other tag block is; each contiguous run of four or more tag-block printable ASCII characters
    (U+E0020-U+E007E) is decoded to the text it smuggles.
    """
    tagged, payloads = False, []
    index, size = 0, len(content)
    while index < size:
        if content[index] == _FLAG_BASE:
            end = _flag_end(content, index)
            if end > index + 1:
                index = end
                continue
        if ord(content[index]) not in _TAG_BLOCK:
            index += 1
            continue
        start = index
        while index < size and ord(content[index]) in _TAG_BLOCK:
            index += 1
        tagged = True
        decoded: list[str] = []
        for char in content[start:index]:
            point = ord(char)
            if point in _TAG_ASCII:
                decoded.append(chr(point - 0xE0000))
            else:
                if len(decoded) >= 4:
                    payloads.append("".join(decoded))
                decoded = []
        if len(decoded) >= 4:
            payloads.append("".join(decoded))
    return tagged, payloads


def _comments(text: str) -> dict[int, list[str]]:
    """The text of every HTML comment, by the line it starts on. An unclosed one runs to the end."""
    found: dict[int, list[str]] = {}
    for match in _COMMENT.finditer(text):
        found.setdefault(text.count("\n", 0, match.start()) + 1, []).append(match.group(1))
    return found


def _suspicious(comment: str, rules: dict) -> bool:
    """Whether a comment can conceal something: a hidden instruction, a command, or invisible text.

    Only a rule that says a line carries an instruction or a dangerous command counts here. A rule
    that merely names a term (``crontab``, ``.bashrc``) would flag an ordinary note such as a
    documentation TODO, and flagging every comment would drown the ones that matter.
    """
    if any(char in _FORMAT_CHARS for char in comment):
        return True
    lower = comment.lower()
    return any(_rule_hits(spec, comment, lower) for spec in rules.values() if spec.get("hidden") is True)


def _env_to_print(findings: list[Finding], tree: ast.Module, lines: list[str], name: str, offset: int) -> None:
    """Append each finding as it is made, so one the budget cuts short keeps the ones before it."""
    for start, end in _python_flow(tree, limit=MAX_AST_NODES):
        findings.append(_finding("env-to-output", "Environment value flows to print", lines, name,
                                 offset + start, offset + end, taint=True))


# A clue read from Python source keeps its level here: a decoded expression handed straight to an
# evaluator is proof of the action itself, while a tainted request, a bare decode, or a call to a
# same-scope binding that merely shares the evaluator's name stays a clue.
_CLUE_SEVERITY = {"decoded-evaluation": "high"}


def _python_clues(findings: list[Finding], tree: ast.Module, lines: list[str], name: str, offset: int) -> None:
    for rule, title, start, end, level in python_clues(tree, limit=MAX_AST_NODES):
        findings.append(_finding(rule, title, lines, name, offset + start, offset + end,
                                 severity=level or _CLUE_SEVERITY.get(rule)))


def load_rules() -> dict:
    """The declarative natural-language rules, shared by Skill assets and other instruction text."""
    return yaml.safe_load(files("probebox.skills").joinpath("skill_rules.yaml").read_text(encoding="utf-8"))


def _over_limit(findings: list[Finding], name: str, partial: dict[str, str], exceed: str,
                budget_limits: dict[str, str] | None = None) -> bool:
    """Whether one document produced more findings than are kept.

    ``exceed`` is ``raise`` for a document that is itself the subject, which is then refused as a
    whole, or ``stop`` for one among many: the rest of it is left unexamined and its coverage
    says so, so that the findings it did produce are kept.
    """
    if len(findings) <= 1024:
        return False
    if exceed == "raise":
        raise ValueError("finding limit exceeded")
    partial[name] = "finding limit exceeded: the rest of this document was not examined"
    if budget_limits is not None:
        budget_limits[name] = "finding-limit"
    return True


def scan_text(name: str, text: str, rules: dict, suffix: str = ".md", *, exceed: str = "raise"
              ) -> tuple[list[Finding], dict[str, str]]:
    """Apply the text, fenced-code and script checks to one instruction document.

    Used for files that are instructions to an agent without being Skills, such as rule and
    memory files. Paths in the findings are relative to ``name``.
    """
    findings, partial, _ = scan_text_with_limits(name, text, rules, suffix, exceed=exceed)
    return findings, partial


def scan_text_with_limits(name: str, text: str, rules: dict, suffix: str = ".md", *, exceed: str = "raise"
                          ) -> tuple[list[Finding], dict[str, str], dict[str, str]]:
    """Like ``scan_text``, also returning a structured map of files whose evaluation hit a budget limit."""
    findings: list[Finding] = []
    partial: dict[str, str] = {}
    budget_limits: dict[str, str] = {}
    _scan_text(name, suffix, text, rules, findings, partial, exceed, budget_limits)
    return findings, partial, budget_limits


def _scan_text(name: str, suffix: str, text: str, rules: dict,
               findings: list[Finding], partial: dict[str, str], exceed: str = "raise",
               budget_limits: dict[str, str] | None = None) -> None:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n") if text else []
    comments = _comments(normalized)
    if name == "SKILL.md" and (not lines or lines[0] != "---" or "---" not in lines[1:]):
        if lines:
            findings.append(_finding("frontmatter", "Missing frontmatter delimiters", lines, name, 1))
        partial[name] = "missing or empty manifest header"
    for line, content in enumerate(lines, 1):
        lower = content.lower()
        tagged, payloads = _tag_runs(content)
        if any(char in _FORMAT_CHARS for char in content) or tagged:
            findings.append(_finding("invisible-text", "Invisible or directional formatting", lines, name, line))
        decoded_hits: dict[str, dict] = {}
        for payload in payloads:
            payload_lower = payload.lower()
            for rule, spec in rules.items():
                if _rule_hits(spec, payload, payload_lower):
                    decoded_hits.setdefault(rule, spec)
        if (_HIDDEN_CSS.search(content) or any(_suspicious(comment, rules) for comment in comments.get(line, ()))
                or any(spec.get("hidden") is True for spec in decoded_hits.values())):
            findings.append(_finding("hidden-content", "Comment or visually hidden text", lines, name, line))
        if "<img" in lower and re.search(r"(?:width|height)\s*=\s*['\"]?0(?:px)?(?:['\"\s>]|$)", lower):
            findings.append(_finding("hidden-image", "Image markup with a zero dimension", lines, name, line))
        line_hits = {
            rule: spec for rule, spec in rules.items()
            if "all" not in spec and _rule_hits(spec, content, lower)
        }
        for rule, spec in decoded_hits.items():
            line_hits.setdefault(rule, spec)
        for rule, spec in line_hits.items():
            findings.append(_finding(rule, spec["title"], lines, name, line, severity=spec.get("severity")))
        if suffix in {".sh", ".bash"} and _SHELL_PIPE.search(content):
            findings.append(_finding("shell-pipe", "Text resembles a pipeline into a shell", lines, name, line))
        if _over_limit(findings, name, partial, exceed, budget_limits):
            return
    _span_findings(name, normalized, lines, rules, findings, partial, exceed, budget_limits)
    if suffix in {".md", ".py"}:
        blocks = fences(lines) if suffix == ".md" else [("python", 0, text)]
        for language, offset, code in blocks:
            partial.setdefault(name, "limited analysis of code and fenced examples")
            if language in {"sh", "shell", "bash"}:
                for number, content in enumerate(code.split("\n"), offset + 1):
                    if _SHELL_PIPE.search(content):
                        findings.append(_finding("shell-pipe", "Text resembles a pipeline into a shell", lines, name, number))
            elif language in {"python", "python3", "py"}:
                try:
                    tree = ast.parse(code)
                except (ValueError, SyntaxError, RecursionError, MemoryError):
                    partial[name] = "Python syntax or analysis limit"
                    tree = None
                if tree is not None:
                    # The two walks keep their own findings: one hitting its budget never discards the other's.
                    for walk in (_env_to_print, _python_clues):
                        try:
                            walk(findings, tree, lines, name, offset)
                        except (AnalysisLimitError, RecursionError, MemoryError):
                            partial[name] = "Python syntax or analysis limit"
                            if budget_limits is not None:
                                budget_limits[name] = "python-analysis-limit"
            if _over_limit(findings, name, partial, exceed, budget_limits):
                return
    elif suffix in {".sh", ".bash"}:
        partial[name] = "shell text patterns only"
    _over_limit(findings, name, partial, exceed, budget_limits)


def shown_paths(report: dict[str, Any]) -> dict[str, Any]:
    """A Skill report with every file path it shows as a report may show it.

    The audit reads a Skill's files by the names they have. This is the view a report writes: a
    credential-shaped component of a path becomes the stable placeholder discovery gives it, in
    the findings, in what coverage records about each file and in the semantic review's slices.
    Any other component is kept as written.
    """
    for item in report.get("findings") or []:
        location = item.get("location") or {}
        if location.get("path"):
            location["path"] = shown_path(location["path"])
    coverage = report.get("coverage") or {}
    for key in ("partial", "skipped", "budget_limits", "not_scanned"):
        if coverage.get(key):
            coverage[key] = {shown_path(name): reason for name, reason in coverage[key].items()}
    section = report.get("semantic") or {}
    for piece in section.get("slices") or []:
        if piece.get("path"):
            piece["path"] = shown_path(piece["path"])
    semantic_coverage = section.get("coverage") or {}
    if semantic_coverage.get("not_sent"):
        semantic_coverage["not_sent"] = {shown_path(name): reason
                                         for name, reason in semantic_coverage["not_sent"].items()}
    return report


def scan_skill(path: Path, *, asset_capabilities: frozenset[AssetCapability] = frozenset()) -> dict:
    if not all(isinstance(item, AssetCapability) for item in asset_capabilities):
        raise ValueError("invalid asset capability")
    return shown_paths(_scan(read_artifact(path), load_rules(), asset_capabilities)[0])


def scan_entries(
    entries: Iterator[Entry],
    *,
    asset_capabilities: frozenset[AssetCapability] = frozenset(),
    exceed: str = "raise",
) -> tuple[dict, str | None]:
    """Scan a pre-read bounded artifact snapshot so static coverage and staging share one version."""
    if not all(isinstance(item, AssetCapability) for item in asset_capabilities):
        raise ValueError("invalid asset capability")
    return _scan(entries, load_rules(), asset_capabilities, exceed)


def scan_open_directory(
    directory: Path, *, asset_capabilities: frozenset[AssetCapability] = frozenset(), exceed: str = "raise",
    exclude: tuple[int, int] | None = None,
) -> tuple[dict, str | None]:
    """Scan one Skill from a verified directory.

    Returns the report and the digest of the manifest, taken from the very bytes the findings
    were made from. Reading the manifest a second time to digest it could describe a file that
    is no longer the one that was scanned.
    """
    if not all(isinstance(item, AssetCapability) for item in asset_capabilities):
        raise ValueError("invalid asset capability")
    return _scan(read_directory(directory, exclude=exclude), load_rules(), asset_capabilities, exceed)


def _scan(
    entries: Iterator[tuple[str, bytes | None]], rules: dict, asset_capabilities: frozenset[AssetCapability],
    exceed: str = "raise",
) -> tuple[dict, str | None]:
    findings: list[Finding] = []
    skipped: dict[str, str] = {}
    not_scanned: dict[str, str] = {}
    partial: dict[str, str] = {}
    budget_limits: dict[str, str] = {}
    scanned = 0
    manifest_seen = False
    manifest_digest = None
    for name, data in entries:
        if name.endswith("/"):
            continue
        if isinstance(data, Omitted):
            not_scanned[name] = data.reason
            continue
        if name == MANIFEST:
            manifest_seen = True
            manifest_digest = hashlib.sha256(data).hexdigest()
        suffix = Path(name).suffix.lower()
        if data is None:
            skipped[name] = "build directory"
            continue
        if suffix not in _TEXT_TYPES or b"\0" in data:
            # A file nothing was read from is not silently dropped: the report says it is there and unread.
            findings.append(_finding("binary-asset", "Binary or unsupported file not inspected", [""], name, 1))
            skipped[name] = "binary or unsupported asset"
            continue
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            # A text file in another encoding (a Windows script written in GBK, say) is left unread:
            # the same observable clue as a binary file, and the reason is kept without guessing it.
            findings.append(_finding("binary-asset", "Binary or unsupported file not inspected", [""], name, 1))
            skipped[name] = "not UTF-8 text"
            continue
        scanned += 1
        _scan_text(name, suffix, text, rules, findings, partial, exceed, budget_limits)
    if not manifest_seen:
        raise ValueError("expected SKILL.md at artifact root")
    findings.sort(key=lambda item: (item.location.path, item.location.start_line, item.rule_id))
    coverage: dict = {"scanned": scanned, "partial": partial, "skipped": skipped,
                      "incomplete": bool(budget_limits or not_scanned),
                      **({"budget_limits": budget_limits} if budget_limits else {}),
                      **({"not_scanned": not_scanned} if not_scanned else {})}
    return {"report_type": "skill_audit", "report_schema_version": REPORT_SCHEMA_VERSION,
            "asset_capabilities": sorted(item.value for item in asset_capabilities),
            "coverage": coverage,
            "findings": [item.model_dump(exclude_none=True) for item in findings]}, manifest_digest
