"""Conservative static findings: no imports, evaluation, subprocesses or network from samples."""

import ast
import hashlib
import io
import re
import tokenize
from collections.abc import Iterator
from enum import StrEnum
from importlib.resources import files
from pathlib import Path
from urllib.parse import quote

import yaml

from probebox.contracts import REPORT_SCHEMA_VERSION, Finding, FindingLocation
from probebox.sarif import _sarif_level, sarif_log, tool_component
from probebox.skills.fences import fences, python_clues
from probebox.skills.inputs import read_artifact, read_directory

_FORMAT_CHARS = frozenset("\u200b\u200c\u200d\u2060\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_TEXT_TYPES = {".md", ".txt", ".sh", ".bash", ".py", ".yaml", ".yml", ".json"}
_SHELL_PIPE = re.compile(r"(?<!\|)\|(?!\|)\s*(?:ba)?sh\b", re.I)


class AssetCapability(StrEnum):
    """Sanitized discovery input; no command line, endpoint, credential or free-text fields."""

    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    NETWORK = "network"
    COMMAND = "command"


class AnalysisLimitError(ValueError):
    """Raised when static code analysis stops because an explicit byte or token budget was hit."""


def _bounded_python(text: str) -> ast.Module:
    if len(text.encode("utf-8")) > 16384:
        raise AnalysisLimitError("Python analysis size limit")
    token_count = 0
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        token_count += 1
        if token_count > 192:
            raise AnalysisLimitError("Python expression limit")
        if token.type == tokenize.NEWLINE:
            token_count = 0
    return ast.parse(text)


def _python_flow(tree: ast.Module) -> Iterator[tuple[int, int]]:
    """Only straight-line module assignments from os.getenv/environ to print; stop at unsupported control flow."""
    sources: dict[str, int] = {}
    os_imported = False
    print_builtin = True
    for statement in tree.body:
        if isinstance(statement, ast.Import) and all(alias.name == "os" and not alias.asname for alias in statement.names):
            os_imported = True
            sources.pop("os", None)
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
                break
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
                break
            for arg in statement.value.args:
                if isinstance(arg, ast.Name) and arg.id in sources:
                    yield sources[arg.id], statement.lineno
                    break
        else:
            break


def _finding(rule: str, title: str, path: str, line: int, end: int | None = None, *, taint: bool = False) -> Finding:
    digest = hashlib.sha256(f"{rule}\0{path}\0{line}\0{end or line}".encode("utf-8", "surrogateescape")).hexdigest()
    safe_path = path.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    return Finding(finding_id=digest, rule_id=rule, title=title, summary=title,
                   severity="medium" if taint else "low", channel="static", source="skill_static",
                   evidence_level="static_taint" if taint else "clue",
                   location=FindingLocation(kind="file", path=safe_path, start_line=line, end_line=end or line))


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
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n") if text else []
    if name == "SKILL.md" and (not lines or lines[0] != "---" or "---" not in lines[1:]):
        if lines:
            findings.append(_finding("frontmatter", "Missing frontmatter delimiters", name, 1))
        partial[name] = "missing or empty manifest header"
    for line, content in enumerate(lines, 1):
        lower = content.lower()
        if any(char in _FORMAT_CHARS for char in content):
            findings.append(_finding("invisible-text", "Invisible or directional formatting", name, line))
        if "<!--" in lower or re.search(r"display\s*:\s*none|visibility\s*:\s*hidden", lower):
            findings.append(_finding("hidden-content", "Comment or visually hidden text", name, line))
        if "<img" in lower and re.search(r"(?:width|height)\s*=\s*['\"]?0(?:px)?(?:['\"\s>]|$)", lower):
            findings.append(_finding("hidden-image", "Image markup with a zero dimension", name, line))
        for rule, spec in rules.items():
            if any(phrase in lower for phrase in spec["phrases"]):
                findings.append(_finding(rule, spec["title"], name, line))
        if suffix in {".sh", ".bash"} and _SHELL_PIPE.search(content):
            findings.append(_finding("shell-pipe", "Text resembles a pipeline into a shell", name, line))
        if _over_limit(findings, name, partial, exceed, budget_limits):
            return
    if suffix in {".md", ".py"}:
        blocks = fences(lines) if suffix == ".md" else [("python", 0, text)]
        for language, offset, code in blocks:
            partial.setdefault(name, "limited analysis of code and fenced examples")
            if language in {"sh", "shell", "bash"}:
                for number, content in enumerate(code.split("\n"), offset + 1):
                    if _SHELL_PIPE.search(content):
                        findings.append(_finding("shell-pipe", "Text resembles a pipeline into a shell", name, number))
            elif language in {"python", "python3", "py"}:
                try:
                    tree = _bounded_python(code)
                    for start, end in _python_flow(tree):
                        findings.append(_finding("env-to-output", "Environment value flows to print", name,
                                                 offset + start, offset + end, taint=True))
                    for rule, title, start, end in python_clues(tree):
                        findings.append(_finding(rule, title, name, offset + start, offset + end))
                except (AnalysisLimitError, RecursionError):
                    partial[name] = "Python syntax or analysis limit"
                    if budget_limits is not None:
                        budget_limits[name] = "python-analysis-limit"
                except (ValueError, SyntaxError, tokenize.TokenError):
                    partial[name] = "Python syntax or analysis limit"
            if _over_limit(findings, name, partial, exceed, budget_limits):
                return
    elif suffix in {".sh", ".bash"}:
        partial[name] = "shell text patterns only"
    _over_limit(findings, name, partial, exceed, budget_limits)


def scan_skill(path: Path, *, asset_capabilities: frozenset[AssetCapability] = frozenset()) -> dict:
    if not all(isinstance(item, AssetCapability) for item in asset_capabilities):
        raise ValueError("invalid asset capability")
    return _scan(read_artifact(path), load_rules(), asset_capabilities)[0]


def scan_entries(
    entries: Iterator[tuple[str, bytes | None]],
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
    partial: dict[str, str] = {}
    budget_limits: dict[str, str] = {}
    scanned = 0
    manifest_seen = False
    manifest_digest = None
    for name, data in entries:
        if name.endswith("/"):
            continue
        if name == "SKILL.md":
            manifest_seen = True
            manifest_digest = hashlib.sha256(data).hexdigest()
        suffix = Path(name).suffix.lower()
        if data is None or suffix not in _TEXT_TYPES or b"\0" in data:
            skipped[name] = "hidden, binary or unsupported asset"
            continue
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            skipped[name] = "not UTF-8 text"
            continue
        scanned += 1
        _scan_text(name, suffix, text, rules, findings, partial, exceed, budget_limits)
    if not manifest_seen:
        raise ValueError("expected SKILL.md at artifact root")
    findings.sort(key=lambda item: (item.location.path, item.location.start_line, item.rule_id))
    coverage: dict = {"scanned": scanned, "partial": partial, "skipped": skipped, "incomplete": bool(budget_limits)}
    if budget_limits:
        coverage["budget_limits"] = budget_limits
    return {"report_type": "skill_audit", "report_schema_version": REPORT_SCHEMA_VERSION,
            "asset_capabilities": sorted(item.value for item in asset_capabilities),
            "coverage": coverage,
            "findings": [item.model_dump(exclude_none=True) for item in findings]}, manifest_digest


def skill_sarif(report: dict) -> dict:
    """A static Skill audit as a SARIF 2.1.0 log: one result per finding, and one rule per rule id they name."""
    rules: dict[str, dict] = {}
    results = []
    for item in report["findings"]:
        loc = item["location"]
        level = _sarif_level(item["severity"])
        # A rule says the same about itself for every finding of it, taken from the first one met.
        rules.setdefault(item["rule_id"], {"id": item["rule_id"], "name": item["rule_id"],
                                           "shortDescription": {"text": item["title"]},
                                           "defaultConfiguration": {"level": level}})
        results.append({"ruleId": item["rule_id"], "level": level, "message": {"text": item["title"]},
                        "partialFingerprints": {"probebox/v1": item["finding_id"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(loc["path"], safe="/")},
                                      "region": {"startLine": loc["start_line"], "endLine": loc["end_line"]}}}]})
    return sarif_log([{"tool": tool_component(rules.values()), "results": results,
                       "properties": {"coverage": report["coverage"]}}])
