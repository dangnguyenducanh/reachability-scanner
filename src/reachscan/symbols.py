"""Turn the hunks of a fix commit into vulnerable symbols (SPEC 5.4).

A vulnerable symbol is the outermost function (or method) of the *old* file that
contains a non-trivial changed line.  This is the code-centric method of
Eclipse Steady/Vulas (Ponta et al.), done on the pre-fix source so that line
numbers of deleted lines are valid.
"""
from __future__ import annotations

import ast
import io
import re
import textwrap
import tokenize
import warnings
from dataclasses import dataclass, field
from typing import Callable

from .fixes import FileChange, FixInfo, skip_path

# `__version__ = "1.2.3"` and friends: release bookkeeping that fix commits carry along (certifi, idna and urllib3
# fixes bump the version in the same commit); it is not vulnerable code
_VERSION = re.compile(r"^\s*(__version__|__version_info__|VERSION|version)\s*(:[^=]+)?=")
BROAD = 15  # a fix touching more functions than this is flagged (refactors inflate the symbol set)
_RANK = {"verified": 3, "name-only": 2, "module-only": 1}


@dataclass
class Symbol:
    module: str
    qualname: str                 # "Class.method", "func", or "<module>"
    kind: str                     # "function" | "module"
    confidence: str               # "verified" | "name-only" | "module-only"
    path: str = ""                # repository path of the file the fix changed
    import_only: bool = False     # every changed line in this symbol is an import statement
    note: str | None = None

    @property
    def key(self) -> tuple[str, str]:
        return (self.module, self.qualname)

    def to_dict(self) -> dict:
        return {"module": self.module, "qualname": self.qualname, "kind": self.kind,
                "confidence": self.confidence, "import_only": self.import_only}


@dataclass
class SymbolResult:
    symbols: list[Symbol] = field(default_factory=list)
    broad_fix: bool = False
    reason: str | None = None     # set when there are no symbols
    dropped: list[str] = field(default_factory=list)  # "path: why" for the explain command


# ---------------------------------------------------------------- old-side analysis

@dataclass
class Span:
    qualname: str
    start: int        # first line incl. decorators
    end: int
    indent: int       # column of the `def`
    node: ast.AST = field(repr=False, default=None)


def parse(source: str) -> ast.Module:
    """ast.parse without the SyntaxWarnings old third-party code triggers (invalid escapes)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(source)


def function_spans(tree: ast.Module) -> list[Span]:
    """Outermost defs (module level, inside classes, inside module/class-level if/try/with...).
    Functions nested in functions are folded into their parent (SPEC 5.4.4)."""
    spans: list[Span] = []

    def walk(stmts, prefix: str) -> None:
        for n in stmts:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = min([d.lineno for d in n.decorator_list] + [n.lineno])
                spans.append(Span(prefix + n.name, start, n.end_lineno, n.col_offset, n))
            elif isinstance(n, ast.ClassDef):
                walk(n.body, prefix + n.name + ".")
            else:  # if/try/with/for/while/match blocks can hold defs too
                for field_name in ("body", "orelse", "finalbody", "handlers", "cases"):
                    sub = getattr(n, field_name, None)
                    if isinstance(sub, list):
                        walk([x for x in sub if isinstance(x, ast.stmt)] +
                             [y for x in sub if isinstance(x, (ast.ExceptHandler, ast.match_case)) for y in x.body], prefix)

    walk(tree.body, "")
    return spans


def docstring_spans(tree: ast.Module) -> list[tuple[int, int]]:
    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            b = node.body
            if b and isinstance(b[0], ast.Expr) and isinstance(b[0].value, ast.Constant) and isinstance(b[0].value.value, str):
                out.append((b[0].lineno, b[0].end_lineno))
    return out


def trivial_lines(source: str, tree: ast.Module) -> set[int]:
    """Old-side line numbers that hold only a comment, nothing, or a docstring."""
    lines = source.splitlines()
    out = {i for i, l in enumerate(lines, 1) if not l.strip() or _VERSION.match(l)}
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT and tok.line.strip().startswith("#"):
                out.add(tok.start[0])
    except (tokenize.TokenError, IndentationError):
        pass
    for a, b in docstring_spans(tree):
        out.update(range(a, b + 1))
    return out


def import_lines(tree: ast.Module) -> set[int]:
    out: set[int] = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            out.update(range(n.lineno, n.end_lineno + 1))
    return out


def added_is_trivial(added: list[str]) -> bool:
    """New side adds only blank lines, comments or a lone string (docstring) statement."""
    code = [l for l in added if l.strip() and not l.strip().startswith("#") and not _VERSION.match(l)]
    if not code:
        return True
    try:
        tree = parse(textwrap.dedent("\n".join(code)))
    except SyntaxError:
        return False
    return all(isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) for n in tree.body)


def _norm_line(l: str) -> str:
    return " ".join(l.split())


@dataclass
class _Hit:
    deleted: list[str] = field(default_factory=list)   # non-trivial deleted old lines owned by the symbol
    changed: set[int] = field(default_factory=set)     # old line numbers owned by the symbol
    only_imports: bool = True
    path: str = ""


def map_file(fc: FileChange) -> tuple[dict[tuple[str, str], _Hit], str | None]:
    """Old-side hunks -> {("function"|"module", qualname): hit}.  Second value = note if the file could not be parsed."""
    src = fc.old_source or ""
    try:
        tree = parse(src)
    except (SyntaxError, ValueError):
        # Cannot place the lines: be conservative and treat the whole module as the symbol.
        return {("module", "<module>"): _Hit(path=fc.path, only_imports=False)}, "old source does not parse"
    spans = function_spans(tree)
    triv, imps = trivial_lines(src, tree), import_lines(tree)
    doc_lines = {ln for a, b in docstring_spans(tree) for ln in range(a, b + 1)}
    lines = src.splitlines()
    hits: dict[tuple[str, str], _Hit] = {}

    def owner(line: int) -> Span | None:
        for s in spans:
            if s.start <= line <= s.end:
                return s
        return None

    def add(kind: str, qual: str, line: int, deleted: bool) -> None:
        h = hits.setdefault((kind, qual), _Hit(path=fc.path))
        h.changed.add(line)
        h.only_imports &= line in imps
        if deleted and 1 <= line <= len(lines) and line not in triv:
            h.deleted.append(lines[line - 1])

    for (a, b, _c, _d), added in zip(fc.hunks, fc.added):
        if b > 0:
            old = set(range(a, a + b))
            nt = old - triv
            # a hunk that only touches docstring text rewrites docstring text: the added lines cannot be
            # parsed on their own, so the old side decides
            in_doc = bool(old & doc_lines)
            if not nt and (in_doc or added_is_trivial(added)):
                continue                         # comment / docstring / blank-only change
            for ln in sorted(nt or old):
                s = owner(ln)
                add("function", s.qualname, ln, True) if s else add("module", "<module>", ln, True)
        else:                                    # pure insertion after old line `a`
            if added_is_trivial(added) or any(x <= a < y for x, y in docstring_spans(tree)):
                continue                         # new comment, or new text inside an existing docstring
            # git reports an insertion after the blank lines that trail a function; step back over them
            back = a
            while back > 0 and (back > len(lines) or not lines[back - 1].strip()):
                back -= 1
            s = owner(back)
            if s is None:
                continue                         # between top-level definitions: new code, no old function
            first = next((x for x in added if x.strip()), "")
            indent = len(first) - len(first.lstrip())
            # inside the function, or just after its last line but indented deeper than its `def`
            if a < s.end or indent > s.indent:
                add("function", s.qualname, a, False)
    return hits, None


# ---------------------------------------------------------------- map to the installed distribution

def repo_path_to_module(path: str, modules: dict[str, str]) -> str | None:
    """`src/jinja2/filters.py` -> `jinja2.filters` if the dist ships it (longest path suffix first)."""
    parts = path[:-3].split("/") if path.endswith(".py") else path.split("/")
    if parts and parts[-1] == "__init__":
        parts.pop()
    for i in range(len(parts)):
        mod = ".".join(parts[i:])
        if mod in modules:
            return mod
    return None


def extract(fix: FixInfo, modules: dict[str, str], read_dist: Callable[[str], str | None]) -> SymbolResult:
    """Symbols of every commit in `fix`, checked against the installed sources.

    modules:   module name -> dist-relative path (sources.module_files)
    read_dist: dist-relative path -> source text
    """
    res = SymbolResult()
    best: dict[tuple[str, str], Symbol] = {}
    saw_file = not_in_dist = no_function = 0
    for commit in fix.commits:
        for fc in commit.files:
            if skip_path(fc.path) or fc.old_source is None:
                continue
            saw_file += 1
            mod = repo_path_to_module(fc.path, modules)
            if mod is None:
                not_in_dist += 1
                res.dropped.append(f"{fc.path}: not in the shipped distribution")
                continue
            hits, note = map_file(fc)
            if not hits:
                no_function += 1
                res.dropped.append(f"{fc.path}: no old function changed (only new definitions or comments)")
                continue
            inst_src = read_dist(modules[mod]) or ""
            try:
                inst_tree = parse(inst_src)
            except SyntaxError:
                inst_tree, inst_src = None, ""
            inst_spans = {s.qualname: s for s in function_spans(inst_tree)} if inst_tree else {}
            for (kind, qual), hit in hits.items():
                if kind == "module":
                    sym = Symbol(mod, "<module>", "module", "module-only", fc.path, hit.only_imports, note)
                else:
                    span = inst_spans.get(qual)
                    if span is None:
                        res.dropped.append(f"{mod}:{qual}: symbol_missing in the installed version")
                        continue
                    body = {_norm_line(l) for l in inst_src.splitlines()[span.start - 1:span.end]}
                    dels = [_norm_line(l) for l in hit.deleted if l.strip()]
                    # verified = at least half of the deleted old lines still exist in the installed function
                    ok = bool(dels) and sum(l in body for l in dels) * 2 >= len(dels)
                    sym = Symbol(mod, qual, "function", "verified" if ok else "name-only", fc.path, hit.only_imports)
                cur = best.get(sym.key)
                if cur is None or _RANK[sym.confidence] > _RANK[cur.confidence]:
                    best[sym.key] = sym
    res.symbols = sorted(best.values(), key=lambda s: (s.module, s.qualname))
    res.broad_fix = sum(s.kind == "function" for s in res.symbols) > BROAD
    if not res.symbols:
        res.reason = ("not_in_dist" if not_in_dist and not_in_dist == saw_file else
                      "symbol_missing" if any("symbol_missing" in d for d in res.dropped) else
                      "no_function" if no_function else "no_symbols")
    return res
