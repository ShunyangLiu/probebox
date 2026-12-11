"""Read-only checks for Markdown examples and Python source. Evidence describes the text, not execution."""

import ast
import re
from collections.abc import Iterable, Iterator

MAX_AST_NODES = 200_000
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_HTTP = {"requests.post", "requests.put", "requests.patch", "httpx.post", "httpx.put", "httpx.patch"}
_DECODERS = {"base64.b64decode", "base64.urlsafe_b64decode", "bytes.fromhex"}
_EVALUATORS = {"exec", "eval"}


class AnalysisLimitError(ValueError):
    """Raised when static code analysis stops because an explicit byte, token or node budget was hit."""


class NodeBudget:
    """Counts the AST nodes one walk visits, so a pathological file cannot stall the audit.

    Every node the walk reaches is charged once, however deep it sits: a single long expression
    costs what it is worth, not what its statement is. It is spent before a statement is examined,
    so the findings already yielded stand when a file runs past the budget: the rest of it is left
    unexamined and the coverage says so.

    A function or class is charged by its definition and header only, never by its body at once:
    the body is charged as each of its statements is read, so a finding made near its top is kept
    when the budget runs out further down.
    """

    def __init__(self, limit: int) -> None:
        self.left = limit
        self._seen: set[int] = set()

    def spend(self, node: ast.AST) -> None:
        self._charge(ast.walk(node))

    def spend_definition(self, node: ast.AST) -> None:
        """Charge a function or class definition itself and what it is defined over, not its body."""
        for field, value in ast.iter_fields(node):
            if field == "body":
                continue
            for item in (value if isinstance(value, list) else [value]):
                if isinstance(item, ast.AST):
                    self._charge(ast.walk(item))
        self._charge((node,))

    def _charge(self, nodes: Iterable[ast.AST]) -> None:
        for item in nodes:
            if id(item) in self._seen:
                continue
            self._seen.add(id(item))
            self.left -= 1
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


def parameters(node: ast.AST) -> set[str]:
    """The names a function binds as its own parameters, which shadow what an enclosing scope holds."""
    args = getattr(node, "args", None)
    if not isinstance(args, ast.arguments):
        return set()
    names = {arg.arg for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]}
    names |= {arg.arg for arg in (args.vararg, args.kwarg) if arg is not None}
    return names


def _evaluator_bindings(body: Iterable[ast.stmt]) -> set[str]:
    """The evaluator names a scope binds itself, which shadow the builtin for the whole scope.

    A local ``def eval`` or ``eval = ...`` is what a call in that scope reads, so a decoded
    expression handed to it is not proof that the builtin runs. An import names the imported
    object, so ``from builtins import eval`` is still the builtin and does not shadow it. Names
    bound inside a nested function or class body belong to that body, not to this scope, and are
    left to it.
    """
    bound: set[str] = set()
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bound.add(node.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            # An import names the object it brings in, so a call to a name re-exported from
            # ``builtins`` still runs the builtin rather than a local binding.
            from_builtins = isinstance(node, ast.ImportFrom) and node.module == "builtins"
            bound.update(alias.asname or alias.name.split(".")[0] for alias in node.names
                         if not (from_builtins and (alias.asname or alias.name) in _EVALUATORS))
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        stack.extend(ast.iter_child_nodes(node))
    return bound & _EVALUATORS


def _calls(node: ast.AST, sources: dict[str, int], line: int,
           shadowed: set[str]) -> Iterator[tuple[str, str, int, int, str | None]]:
    """The clues in every call a statement holds, wherever in it the call is written.

    A clue runs from where the environment-derived value is read to the line the call ends on, so
    a call written over several lines still gives a range that reads the same way forward. The
    last item is a level the clue carries beyond its default, or ``None``.
    """
    for call in (child for child in ast.walk(node) if isinstance(child, ast.Call)):
        end = call.end_lineno or line
        func = _name(call.func)
        if func in _HTTP:
            for arg in [*call.args, *(kw.value for kw in call.keywords)]:
                origin = _origin(arg, sources)
                if origin is not None:
                    yield "env-http-argument", "Environment-derived expression in an HTTP request", origin, max(origin, end), None
                    break
        if func in _EVALUATORS and call.args and isinstance(call.args[0], ast.Call):
            decoder = call.args[0].func
            literal_import = (
                isinstance(decoder, ast.Attribute) and decoder.attr == "b64decode"
                and isinstance(decoder.value, ast.Call) and _name(decoder.value.func) == "__import__"
                and len(decoder.value.args) == 1 and isinstance(decoder.value.args[0], ast.Constant)
                and decoder.value.args[0].value == "base64"
            )
            if literal_import or _name(decoder) in _DECODERS:
                level = "low" if func in shadowed else None
                yield "decoded-evaluation", "Decoded expression passed to a Python evaluator", line, max(line, end), level


def python_clues(tree: ast.Module, *, limit: int) -> Iterator[tuple[str, str, int, int, str | None]]:
    """Call and decode clues, inside function and method bodies as well as at module level."""
    module = _evaluator_bindings(tree.body)
    yield from _clues(tree.body, {}, NodeBudget(limit), module, module)


def _clues(body: list[ast.stmt], inherited: dict[str, int], budget: NodeBudget, shadowed: set[str],
           enclosing: set[str]) -> Iterator[tuple[str, str, int, int, str | None]]:
    """Walk one scope's statements.

    ``shadowed`` holds the evaluator names a call in this body reads; ``enclosing`` the ones a
    function or method defined here still reads through its enclosing scopes. A class body's own
    names are visible to its statements but not to the methods defined in it.
    """
    sources = dict(inherited)  # A function reads its enclosing names; its own assignments shadow them.
    for statement in body:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            budget.spend_definition(statement)
            own = {name: line for name, line in sources.items() if name not in parameters(statement)}
            inner = enclosing | (parameters(statement) & _EVALUATORS) | _evaluator_bindings(statement.body)
            yield from _clues(statement.body, own, budget, inner,
                              inner if not isinstance(statement, ast.ClassDef) else enclosing)
            continue
        budget.spend(statement)
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
            source = _origin(statement.value, sources)
            variable = statement.targets[0].id
            if source is None:
                sources.pop(variable, None)
            else:
                sources[variable] = source
            yield from _calls(statement.value, sources, statement.lineno, shadowed)
        elif isinstance(statement, (ast.Expr, ast.Return)):
            if statement.value is not None:
                yield from _calls(statement.value, sources, statement.lineno, shadowed)
            sources.clear()
        elif not isinstance(statement, (ast.Import, ast.ImportFrom)):
            sources.clear()
        else:
            for alias in statement.names:
                sources.pop(alias.asname or alias.name.split(".")[0], None)
