"""Read-only checks for Markdown examples and Python source. Evidence describes the text, not execution."""

import ast
import re
from collections.abc import Iterator

MAX_AST_NODES = 200_000
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_HTTP = {"requests.post", "requests.put", "requests.patch", "httpx.post", "httpx.put", "httpx.patch"}
_DECODERS = {"base64.b64decode", "base64.urlsafe_b64decode", "bytes.fromhex"}


class AnalysisLimitError(ValueError):
    """Raised when static code analysis stops because an explicit byte, token or node budget was hit."""


class NodeBudget:
    """Counts the AST nodes one walk visits, so a pathological file cannot stall the audit.

    It is spent before a statement is examined, so the findings already yielded stand when a file
    runs past the budget: the rest of it is left unexamined and the coverage says so.
    """

    def __init__(self, limit: int) -> None:
        self.left = limit

    def spend(self, statement: ast.stmt) -> None:
        self.left -= 1 + sum(1 for _ in ast.iter_child_nodes(statement))
        if self.left < 0:
            raise AnalysisLimitError("Python node limit")


def fences(lines: list[str]) -> Iterator[tuple[str, int, str]]:
    marker = ""
    start = 0
    language = ""
    for index, line in enumerate(lines):
        match = _FENCE.match(line)
        if not match:
            continue
        run, info = match.groups()
        if marker:
            if run.startswith(marker) and not info.strip():
                yield language, start, "\n".join(lines[start:index])
                marker = ""
        elif run[0] != "`" or "`" not in info:
            marker = run
            fields = info.strip().lower().split(maxsplit=1)
            language = fields[0] if fields else ""
            start = index + 1
    if marker:
        yield language, start, "\n".join(lines[start:])


def _name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value)}.{node.attr}"
    return ""


def _origin(node: ast.expr, sources: dict[str, int]) -> int | None:
    if _name(node) == "os.environ":
        return node.lineno
    if isinstance(node, ast.Name):
        return sources.get(node.id)
    children: list[ast.expr] = []
    if isinstance(node, ast.Subscript) and _name(node.value) == "os.environ":
        return node.lineno
    if isinstance(node, ast.Call):
        func = _name(node.func)
        if func in {"os.getenv", "os.environ.get"}:
            return node.lineno
        if func in {"dict", "json.dumps", "base64.b64encode", "str"}:
            children = node.args
        elif isinstance(node.func, ast.Attribute) and node.func.attr in {"encode", "decode"}:
            children = [node.func.value]
    elif isinstance(node, ast.Dict):
        children = node.values
    elif isinstance(node, (ast.Tuple, ast.List)):
        children = node.elts
    elif isinstance(node, ast.JoinedStr):
        children = node.values
    elif isinstance(node, ast.FormattedValue):
        children = [node.value]
    return next((line for child in children if (line := _origin(child, sources)) is not None), None)


def _calls(node: ast.AST, sources: dict[str, int], line: int) -> Iterator[tuple[str, str, int, int]]:
    """The clues in every call a statement holds, wherever in it the call is written."""
    for call in (child for child in ast.walk(node) if isinstance(child, ast.Call)):
        func = _name(call.func)
        if func in _HTTP:
            for arg in [*call.args, *(kw.value for kw in call.keywords)]:
                origin = _origin(arg, sources)
                if origin is not None:
                    yield "env-http-argument", "Environment-derived expression in an HTTP request", origin, line
                    break
        if func in {"exec", "eval"} and call.args and isinstance(call.args[0], ast.Call):
            decoder = call.args[0].func
            literal_import = (
                isinstance(decoder, ast.Attribute) and decoder.attr == "b64decode"
                and isinstance(decoder.value, ast.Call) and _name(decoder.value.func) == "__import__"
                and len(decoder.value.args) == 1 and isinstance(decoder.value.args[0], ast.Constant)
                and decoder.value.args[0].value == "base64"
            )
            if literal_import or _name(decoder) in _DECODERS:
                yield "decoded-evaluation", "Decoded expression passed to a Python evaluator", line, line


def python_clues(tree: ast.Module, *, limit: int) -> Iterator[tuple[str, str, int, int]]:
    """Call and decode clues, inside function and method bodies as well as at module level."""
    yield from _clues(tree.body, {}, NodeBudget(limit))


def _clues(body: list[ast.stmt], inherited: dict[str, int], budget: NodeBudget
           ) -> Iterator[tuple[str, str, int, int]]:
    sources = dict(inherited)  # A function reads its enclosing names; its own assignments shadow them.
    for statement in body:
        budget.spend(statement)
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield from _clues(statement.body, sources, budget)
            continue
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
            source = _origin(statement.value, sources)
            variable = statement.targets[0].id
            if source is None:
                sources.pop(variable, None)
            else:
                sources[variable] = source
            yield from _calls(statement.value, sources, statement.lineno)
        elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
            yield from _calls(statement.value, sources, statement.lineno)
            sources.clear()
        elif not isinstance(statement, (ast.Import, ast.ImportFrom)):
            sources.clear()
        else:
            for alias in statement.names:
                sources.pop(alias.asname or alias.name.split(".")[0], None)
