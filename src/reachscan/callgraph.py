"""Static call graph over the project and the unpacked dependencies (SPEC 5.6).

Nodes are `(module, qualname)`: a function or method (nested defs are folded into their outermost def),
`(module, "<module>")` for the module body that runs on import, `(module, "<main>")` for the
`if __name__ == "__main__":` blocks that run only when the module is the script.

The analysis is flow-insensitive and cheap: names resolve through scopes, imports, re-exports and aliases;
receiver types come from constructor calls, annotations, `self`; everything else is "unknown receiver".
Every construct that is NOT resolved is either an over-approximation (an edge too many) or listed in
DESIGN.md as unmodelled.  The rule behind every edge strength:

  firm  the callee is determined by names and types we resolved
  weak  the callee is only guessed by method name (receiver type unknown, at most 20 candidates)

Nothing here imports or runs analysed code; files are only read and parsed with `ast`.
"""
from __future__ import annotations

import ast
import builtins
import time
import warnings
from collections import deque
from dataclasses import dataclass
from pathlib import Path

MODULE, MAIN = "<module>", "<main>"
FIRM, WEAK = 0, 1
MAX_CANDIDATES = 20            # more same-named methods than this: record the name as "megamorphic" instead of guessing
FAST_AFTER = 50_000            # type-inference computations in one node expansion before cycle-cut results are reused (see Analyzer._cached)
Node = tuple[str, str]

_BUILTINS = set(dir(builtins))
# builtin callables whose result is a plain builtin object: `str(x).strip()` must not become a weak edge
_BUILTIN_VALUE = {"str", "int", "float", "bool", "bytes", "list", "dict", "set", "frozenset", "tuple", "bytearray",
                  "open", "range", "enumerate", "zip", "reversed", "sorted", "len", "repr", "format", "print", "sum",
                  "abs", "round", "min", "max", "map", "filter", "iter"}
# decorators that return the function itself or a plain wrapper: no reference edge to the decorated function
_BENIGN_DECO = {"property", "staticmethod", "classmethod", "abstractmethod", "overload", "final", "wraps",
                "lru_cache", "cache", "cached_property", "contextmanager", "asynccontextmanager", "setter",
                "getter", "deleter", "override", "total_ordering", "abstractproperty"}
_PROPERTY_DECO = {"property", "cached_property", "abstractproperty"}
# methods Python calls implicitly (operators, str(), iteration, `with`, indexing...).  We do not model each protocol;
# instead every instantiated class gets a weak edge to its protocol methods, so none of them is called "unreachable"
_PROTOCOL = {"__str__", "__repr__", "__bool__", "__len__", "__iter__", "__next__", "__getitem__", "__setitem__",
             "__delitem__", "__contains__", "__eq__", "__ne__", "__lt__", "__le__", "__gt__", "__ge__", "__hash__",
             "__add__", "__radd__", "__sub__", "__mul__", "__truediv__", "__floordiv__", "__mod__", "__and__", "__or__",
             "__xor__", "__neg__", "__pos__", "__invert__", "__abs__", "__int__", "__float__", "__index__", "__format__",
             "__bytes__", "__getattr__", "__getattribute__", "__setattr__", "__delattr__", "__get__", "__set__",
             "__delete__", "__call__", "__enter__", "__exit__", "__aenter__", "__aexit__", "__aiter__", "__anext__",
             "__await__", "__del__", "__reversed__", "__copy__", "__deepcopy__", "__reduce__", "__getstate__",
             "__setstate__", "__class_getitem__", "__init_subclass__", "__set_name__", "__missing__", "__fspath__"}
# H1: calls that load code chosen at run time
_H1_IMPORT = {"importlib.import_module", "importlib.__import__", "builtins.__import__"}
_H1_ENTRY = {"importlib.metadata.entry_points", "importlib_metadata.entry_points", "pkg_resources.iter_entry_points",
             "pkg_resources.load_entry_point", "pkg_resources.get_entry_map", "pkg_resources.get_entry_info",
             "importlib.metadata.EntryPoints.select"}
_H1_SCAN = {"pkgutil.iter_modules", "pkgutil.walk_packages", "pkgutil.iter_importers"}


# ------------------------------------------------------------------------------------------ parsing

def parse_file(path: Path) -> tuple[ast.Module, bool]:
    """Parse a file (bytes, so the coding cookie is honoured).  Returns the tree and whether the text
    mentions a run-time import helper (a cheap pre-filter for the import closure)."""
    data = path.read_bytes()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(data), (b"import_module" in data or b"__import__" in data)


_PARSE_ERRORS = (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError, OSError)


def is_main_guard(test: ast.expr) -> bool:
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)):
        return False
    parts = [test.left] + test.comparators
    return (any(isinstance(x, ast.Name) and x.id == "__name__" for x in parts)
            and any(isinstance(x, ast.Constant) and x.value == "__main__" for x in parts))


def is_type_checking(test: ast.expr) -> bool:
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or \
           (isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING")


def sub_blocks(n: ast.stmt):
    """Statement lists nested in a compound statement that are not defs themselves."""
    for f in ("body", "orelse", "finalbody"):
        sub = getattr(n, f, None)
        if isinstance(sub, list):
            yield sub
    for h in getattr(n, "handlers", None) or []:
        yield h.body
    for c in getattr(n, "cases", None) or []:
        yield c.body


def deco_name(d: ast.expr) -> str | None:
    if isinstance(d, ast.Call):
        d = d.func
    if isinstance(d, ast.Name):
        return d.id
    if isinstance(d, ast.Attribute):
        return d.attr
    return None


# ------------------------------------------------------------------------------------------ program

@dataclass
class ModFile:
    path: Path
    dist: str | None        # None = project code
    is_pkg: bool


class Cls:
    """A class defined at module level or inside a class body (classes inside functions are folded)."""
    __slots__ = ("module", "qualname", "bases", "methods", "class_attrs", "annots", "self_attrs")

    def __init__(self, module: str, qualname: str, bases: list[ast.expr]):
        self.module, self.qualname, self.bases = module, qualname, bases
        self.methods: dict[str, str] = {}                  # method name -> qualname of the function
        self.class_attrs: dict[str, list[ast.expr]] = {}   # `name = expr` in the class body
        self.annots: dict[str, ast.expr] = {}              # `name: T` in the class body
        self.self_attrs: dict[str, list] = {}              # `self.name = expr` / `self.name: T` -> [(Func, expr, is_annotation)]


class Func:
    __slots__ = ("module", "qualname", "defs", "cls", "is_prop", "is_static", "is_classm", "env")

    def __init__(self, module: str, qualname: str, cls: str | None):
        self.module, self.qualname, self.cls = module, qualname, cls
        self.defs: list = []          # several defs may share a qualname (property getter/setter, if/else)
        self.is_prop = self.is_static = self.is_classm = False
        self.env: dict | None = None


class Module:
    """Per-module summary: what every name at module level can be bound to, classes, functions, imports."""

    def __init__(self, prog: "Program", name: str, f: ModFile, tree: ast.Module, dyn_hint: bool):
        self.name, self.dist, self.is_pkg, self.tree = name, f.dist, f.is_pkg, tree
        self.pkg = name if f.is_pkg else name.rpartition(".")[0]
        self.bindings: dict[str, list[tuple]] = {}
        self.star: list[str] = []
        self.funcs: dict[str, Func] = {}
        self.classes: dict[str, Cls] = {}
        self.all: set[str] | None = None
        self.main_blocks: list[ast.If] = []
        self.imports: set[str] = set()        # absolute module names to put in the parse set
        self._collect(tree.body, None, "")
        self._scan_imports(tree.body)
        if dyn_hint:
            for n in ast.walk(tree):
                if isinstance(n, ast.Call) and n.args and isinstance(n.args[0], ast.Constant) \
                        and isinstance(n.args[0].value, str) and deco_name(n.func) in ("import_module", "__import__"):
                    self.imports.add(n.args[0].value)

    # -- name binding
    def bind(self, name: str, b: tuple) -> None:
        self.bindings.setdefault(name, []).append(b)

    def rel(self, level: int, module: str | None) -> str | None:
        if level == 0:
            return module
        parts = self.pkg.split(".") if self.pkg else []
        if level - 1 > len(parts):
            return None
        parts = parts[:len(parts) - (level - 1)]
        if module:
            parts += module.split(".")
        return ".".join(parts) or None

    def _collect(self, stmts, cls: Cls | None, prefix: str) -> None:
        for n in stmts:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                q = prefix + n.name
                f = self.funcs.get(q)
                if f is None:
                    f = self.funcs[q] = Func(self.name, q, cls.qualname if cls else None)
                f.defs.append(n)
                names = {deco_name(d) for d in n.decorator_list}
                f.is_prop = f.is_prop or bool(names & _PROPERTY_DECO)
                f.is_static = f.is_static or "staticmethod" in names
                f.is_classm = f.is_classm or "classmethod" in names
                if cls is not None:
                    cls.methods[n.name] = q
                else:
                    self.bind(n.name, ("func", q))
            elif isinstance(n, ast.ClassDef):
                q = prefix + n.name
                c = self.classes[q] = Cls(self.name, q, list(n.bases))
                if cls is None:
                    self.bind(n.name, ("cls", q))
                self._collect(n.body, c, q + ".")
            elif isinstance(n, ast.Import):
                for a in n.names:
                    if a.asname:
                        self.bind(a.asname, ("mod", a.name))
                    else:
                        top = a.name.split(".")[0]
                        self.bind(top, ("mod", top))
            elif isinstance(n, ast.ImportFrom):
                base = self.rel(n.level, n.module)
                if base is None:
                    continue
                for a in n.names:
                    if a.name == "*":
                        self.star.append(base)
                    else:
                        self.bind(a.asname or a.name, ("from", base, a.name))
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        if cls is not None:
                            cls.class_attrs.setdefault(t.id, []).append(n.value)
                        else:
                            self.bind(t.id, ("expr", n.value))
                            if t.id == "__all__":
                                self._all(n.value)
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
                if cls is not None:
                    cls.annots[n.target.id] = n.annotation
                    if n.value is not None:
                        cls.class_attrs.setdefault(n.target.id, []).append(n.value)
                else:
                    self.bind(n.target.id, ("ann", n.annotation))
                    if n.value is not None:
                        self.bind(n.target.id, ("expr", n.value))
            elif isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name) and n.target.id == "__all__" and cls is None:
                self._all(n.value)
            else:
                if isinstance(n, ast.If) and cls is None and prefix == "" and is_main_guard(n.test):
                    self.main_blocks.append(n)
                for sub in sub_blocks(n):
                    self._collect(sub, cls, prefix)
        if cls is not None and prefix:
            self._self_attrs(cls)

    def _self_attrs(self, cls: Cls) -> None:
        """`self.x = expr` / `self.x: T` inside the methods of `cls` give attribute types."""
        for q in set(cls.methods.values()):
            f = self.funcs[q]
            for d in f.defs:
                if not d.args.args:
                    continue
                me = d.args.args[0].arg
                for n in ast.walk(d):
                    if isinstance(n, ast.Assign):
                        for t in n.targets:
                            if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == me:
                                cls.self_attrs.setdefault(t.attr, []).append((f, n.value, False))
                    elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Attribute) \
                            and isinstance(n.target.value, ast.Name) and n.target.value.id == me:
                        cls.self_attrs.setdefault(n.target.attr, []).append((f, n.annotation, True))

    def _all(self, v: ast.expr) -> None:
        if isinstance(v, (ast.List, ast.Tuple)):
            self.all = (self.all or set()) | {e.value for e in v.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)}

    def _scan_imports(self, stmts) -> None:
        """Every import statement anywhere (also inside functions and try/except), except under TYPE_CHECKING."""
        for n in stmts:
            if isinstance(n, ast.Import):
                self.imports.update(a.name for a in n.names)
            elif isinstance(n, ast.ImportFrom):
                base = self.rel(n.level, n.module)
                if base:
                    self.imports.add(base)
                    self.imports.update(f"{base}.{a.name}" for a in n.names if a.name != "*")
            elif isinstance(n, ast.If) and is_type_checking(n.test):
                self._scan_imports(n.orelse)
            else:
                for blk in sub_blocks(n):
                    self._scan_imports(blk)


class Program:
    """The module index (project + distributions) and the parsed import closure."""

    def __init__(self) -> None:
        self.files: dict[str, ModFile] = {}
        self.prefixes: set[str] = set()                 # package and namespace names (they may have no file)
        self.dist_modules: dict[str | None, list[str]] = {}
        self.dist_groups: dict[str, set[str]] = {}      # entry-point groups a distribution registers
        self.trees: dict[str, tuple[ast.Module, bool] | None] = {}
        self.errors: dict[str, str] = {}                # module -> parse error
        self.mods: dict[str, Module] = {}

    def add(self, modules: dict[str, Path], dist: str | None) -> None:
        """Register `module name -> file`.  Earlier registrations win (project before dependencies)."""
        for name, path in modules.items():
            if name in self.files:
                continue
            self.files[name] = ModFile(path, dist, path.name == "__init__.py")
            self.dist_modules.setdefault(dist, []).append(name)
            parts = name.split(".")
            for i in range(1, len(parts)):
                self.prefixes.add(".".join(parts[:i]))

    def is_module(self, name: str) -> bool:
        return name in self.files or name in self.prefixes

    def tree(self, name: str) -> tuple[ast.Module, bool] | None:
        if name not in self.trees:
            try:
                self.trees[name] = parse_file(self.files[name].path)
            except _PARSE_ERRORS as e:
                self.trees[name] = None
                self.errors[name] = f"{type(e).__name__}: {e}"[:200]
        return self.trees[name]

    def load(self, name: str) -> Module | None:
        if name in self.mods:
            return self.mods[name]
        t = self.tree(name)
        if t is None:
            return None
        self.mods[name] = Module(self, name, self.files[name], t[0], t[1])
        return self.mods[name]

    def closure(self, seeds: list[str]) -> None:
        """Parse set = import closure from the seed modules over all import statements (SPEC 5.6, phase 0)."""
        todo: deque[str] = deque()
        seen: set[str] = set()

        def push(name: str) -> None:           # a module and every parent package (their __init__ runs first)
            parts = name.split(".")
            for i in range(1, len(parts) + 1):
                p = ".".join(parts[:i])
                if p in self.files and p not in seen:
                    seen.add(p)
                    todo.append(p)

        for s in seeds:
            push(s)
        while todo:
            m = self.load(todo.popleft())
            if m is not None:
                for imp in m.imports:
                    push(imp)

    def forget_unloaded_trees(self) -> None:
        """Entry detection parses every project file; only the import closure stays in memory."""
        self.trees = {n: t for n, t in self.trees.items() if n in self.mods or n in self.errors}


# ------------------------------------------------------------------------------------------ analysis

class BudgetExceeded(Exception):
    """The time budget ran out inside one node expansion."""


class Facts:
    """What executing one node does: edges, hazards, names of megamorphic calls."""
    __slots__ = ("edges", "hazards", "mega")

    def __init__(self) -> None:
        self.edges: dict[Node, int] = {}
        self.hazards: list[tuple[str, str | None]] = []   # (H1|H2, constant argument | 'lookup' | 'code' | None)
        self.mega: set[str] = set()

    def edge(self, n: Node, strength: int) -> None:
        old = self.edges.get(n)
        if old is None or strength < old:
            self.edges[n] = strength


class Ctx:
    """Where an expression is evaluated.  facts=None means "silent": only the value is wanted (type inference),
    nothing is recorded, so inferring a type never adds an edge to the wrong node."""
    __slots__ = ("mod", "func", "facts")

    def __init__(self, mod: Module, func: Func | None, facts: Facts | None):
        self.mod, self.func, self.facts = mod, func, facts


def _dedupe(vals) -> list:
    return list(dict.fromkeys(vals))


class Analyzer:
    def __init__(self, prog: Program):
        self.prog = prog
        self._facts: dict[Node, Facts] = {}
        self._memo: dict[str, dict] = {k: {} for k in ("attr", "mro", "local", "ret", "attrtype", "mod")}
        self._busy: set = set()
        self._hits = 0
        self._depth = 0
        self._work = 0                       # computations (cache misses) since the current node expansion began
        self.recursion_errors: list[Node] = []
        self._tmp: dict[tuple, object] = {}  # results of cut cycles, kept only until the node expansion ends
        self.deadline: float | None = None   # perf_counter() value after which BudgetExceeded is raised
        self._subs: dict[tuple, list[tuple]] | None = None
        self._mbn: dict[str, list[Node]] | None = None
        self._ann_cache: dict[str, ast.expr | None] = {}

    # -------------------------------------------------- memo with a cycle guard
    def _cached(self, kind: str, key, fn, default=()):
        memo = self._memo[kind]
        if key in memo:
            return memo[key]
        bk = (kind, key)
        if bk in self._busy:
            self._hits += 1
            return default
        if bk in self._tmp:
            return self._tmp[bk]
        self._work += 1
        if self.deadline is not None and not self._work & 1023 and time.perf_counter() > self.deadline:
            raise BudgetExceeded()
        self._busy.add(bk)
        self._depth += 1
        hits = self._hits
        try:
            r = fn()
        finally:
            self._busy.discard(bk)
            self._depth -= 1
        # a result computed while a cycle was cut short may be incomplete: keep it only at the top
        if self._hits == hits or self._depth == 0:
            memo[key] = r
        elif self._work > FAST_AFTER:
            # Without this, a function that reassigns the same variables many times (numerical code) recomputes every
            # value once per cut cycle: exponential time.  After FAST_AFTER computations in one node the incomplete
            # result is reused until the node is done.  Ordinary nodes never get here, so their results are unchanged.
            self._tmp[bk] = r
        return r

    def mod_ctx(self, m: Module) -> Ctx:
        return Ctx(m, None, None)

    def cls(self, key: tuple[str, str]) -> Cls:
        return self.prog.mods[key[0]].classes[key[1]]

    def func(self, m: str, q: str) -> Func:
        return self.prog.mods[m].funcs[q]

    # -------------------------------------------------- module attributes and bindings
    def module_attr(self, m: str, name: str) -> tuple:
        return self._cached("mod", (m, name), lambda: self._module_attr(m, name))

    def _module_attr(self, m: str, name: str) -> tuple:
        out: list = []
        mod = self.prog.mods.get(m)
        if mod is not None:
            for b in mod.bindings.get(name, ()):
                out += self.resolve_binding(mod, b)
            if not out:
                for s in mod.star:
                    sm = self.prog.mods.get(s)
                    if sm is None:
                        continue
                    if (sm.all is not None and name not in sm.all) or (sm.all is None and name.startswith("_")):
                        continue
                    out += self.module_attr(s, name)
        if not out and self.prog.is_module(f"{m}.{name}"):
            out.append(("mod", f"{m}.{name}"))
        return tuple(_dedupe(out))

    def resolve_binding(self, mod: Module, b: tuple) -> list:
        k = b[0]
        if k == "mod":
            return [("mod", b[1])] if self.prog.is_module(b[1]) else [("ext", b[1])]
        if k == "from":
            base, attr = b[1], b[2]
            if self.prog.is_module(base):
                return list(self.module_attr(base, attr))
            return [("ext", f"{base}.{attr}")]
        if k == "func":
            return [("func", mod.name, b[1])]
        if k == "cls":
            return [("cls", mod.name, b[1], True)]
        if k == "expr":
            return self.ev(b[1], self.mod_ctx(mod), base=True)
        if k == "ann":
            return self.ann_values(b[1], self.mod_ctx(mod))
        return []

    # -------------------------------------------------- classes
    def bases(self, key) -> list:
        c = self.cls(key)
        ctx = self.mod_ctx(self.prog.mods[c.module])
        return [(v[1], v[2]) for e in c.bases for v in self.ev(e, ctx, base=True) if v[0] == "cls"]

    def mro(self, key) -> tuple:
        def calc():
            out = [key]
            for b in self.bases(key):
                for k in self.mro(b):
                    if k not in out:
                        out.append(k)
            return tuple(out)
        return self._cached("mro", key, calc, default=(key,))

    def subclasses(self, key) -> list:
        if self._subs is None:
            self._subs = {}
            for m in list(self.prog.mods.values()):
                for q in m.classes:
                    for b in self.bases((m.name, q)):
                        self._subs.setdefault(b, []).append((m.name, q))
        out, todo = [], list(self._subs.get(key, ()))
        while todo:
            k = todo.pop()
            if k not in out:
                out.append(k)
                todo += self._subs.get(k, ())
        return out

    def find_methods(self, key, name: str, cha: bool) -> list[Func]:
        """First definition along the MRO; with `cha` also every override in known subclasses."""
        res: list[Func] = []
        for ck in self.mro(key):
            c = self.cls(ck)
            if name in c.methods:
                res.append(self.func(c.module, c.methods[name]))
                break
            bk = ("alias", ck, name)
            if bk in self._busy:                    # `x = Cls.x` evaluates the lookup it is part of: stop the cycle
                continue
            self._busy.add(bk)
            try:
                for e in c.class_attrs.get(name, ()):   # `__repr__ = __str__` style aliases
                    for v in self.ev(e, self.mod_ctx(self.prog.mods[c.module]), base=True):
                        if v[0] == "func":
                            res.append(self.func(v[1], v[2]))
            finally:
                self._busy.discard(bk)
            if res:
                break
        if cha:
            for sk in self.subclasses(key):
                c = self.cls(sk)
                if name in c.methods:
                    res.append(self.func(c.module, c.methods[name]))
        return list(dict.fromkeys(res))

    def attr_types(self, key, name: str) -> tuple:
        """Values of `obj.name` for an object of class `key` when `name` is data, not a method."""
        def calc():
            out: list = []
            for ck in self.mro(key):
                c = self.cls(ck)
                mctx = self.mod_ctx(self.prog.mods[c.module])
                if name in c.annots:
                    out += self.ann_values(c.annots[name], mctx)
                for e in c.class_attrs.get(name, ()):
                    out += self.ev(e, mctx, base=True)
                for f, e, is_ann in c.self_attrs.get(name, ()):
                    fctx = Ctx(self.prog.mods[f.module], f, None)
                    out += self.ann_values(e, fctx) if is_ann else self.ev(e, fctx, base=True)
            return tuple(_dedupe(out))
        return self._cached("attrtype", (key, name), calc)

    def methods_by_name(self) -> dict[str, list[Node]]:
        if self._mbn is None:
            self._mbn = {}
            for m in self.prog.mods.values():
                for c in m.classes.values():
                    for name, q in c.methods.items():
                        self._mbn.setdefault(name, []).append((m.name, q))
        return self._mbn

    # -------------------------------------------------- annotations and return types
    def ann_values(self, e: ast.expr, ctx: Ctx, depth: int = 0) -> list:
        if depth > 4 or e is None:
            return []
        if isinstance(e, ast.Constant) and isinstance(e.value, str):
            if e.value not in self._ann_cache:
                try:
                    self._ann_cache[e.value] = ast.parse(e.value.strip(), mode="eval").body
                except SyntaxError:
                    self._ann_cache[e.value] = None
            return self.ann_values(self._ann_cache[e.value], ctx, depth + 1)
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.BitOr):
            return self.ann_values(e.left, ctx, depth + 1) + self.ann_values(e.right, ctx, depth + 1)
        silent = Ctx(ctx.mod, ctx.func, None)
        if isinstance(e, (ast.Name, ast.Attribute)):
            return [("inst", v[1], v[2], False) for v in self.ev(e, silent, base=True) if v[0] == "cls"]
        if isinstance(e, ast.Subscript):
            head = self.ev(e.value, silent, base=True)
            args = e.slice.elts if isinstance(e.slice, ast.Tuple) else [e.slice]
            out = []
            for v in head:
                if v[0] == "cls":
                    out.append(("inst", v[1], v[2], False))
                elif v[0] == "ext":
                    tail = v[1].rsplit(".", 1)[-1]
                    if tail in ("Optional", "Union", "Annotated"):
                        for a in (args[:1] if tail == "Annotated" else args):
                            out += self.ann_values(a, silent, depth + 1)
                    elif tail in ("Type", "type"):
                        for a in args:
                            out += [("cls", w[1], w[2], False) for w in self.ann_values(a, silent, depth + 1)]
            return out
        return []

    def returns(self, f: Func) -> tuple:
        def calc():
            ctx = self.mod_ctx(self.prog.mods[f.module])
            out: list = []
            for d in f.defs:
                if d.returns is not None:
                    out += self.ann_values(d.returns, ctx)
            return tuple(_dedupe(out))
        return self._cached("ret", (f.module, f.qualname), calc)

    # -------------------------------------------------- local scope of a function
    def env(self, f: Func) -> dict:
        if f.env is not None:
            return f.env
        env: dict[str, list] = {}
        glob: set[str] = set()
        for d in f.defs:
            first = None
            if f.cls is not None and d.args.posonlyargs + d.args.args and not f.is_static:
                first = (d.args.posonlyargs + d.args.args)[0]
                env.setdefault(first.arg, []).append(("cls" if f.is_classm else "self", f.cls))
            for n in ast.walk(d):
                t = type(n)
                if t is ast.arg:
                    if n is first:
                        continue
                    env.setdefault(n.arg, []).append(("ann", n.annotation) if n.annotation is not None else ("opaque",))
                elif t is ast.Assign:
                    for tg in n.targets:
                        if isinstance(tg, ast.Name):
                            env.setdefault(tg.id, []).append(("expr", n.value))
                        else:
                            self._opaque(tg, env)
                elif t is ast.AnnAssign and isinstance(n.target, ast.Name):
                    env.setdefault(n.target.id, []).append(("ann", n.annotation))
                    if n.value is not None:
                        env[n.target.id].append(("expr", n.value))
                elif t is ast.NamedExpr and isinstance(n.target, ast.Name):
                    env.setdefault(n.target.id, []).append(("expr", n.value))
                elif t in (ast.For, ast.AsyncFor, ast.comprehension, ast.AugAssign):
                    self._opaque(n.target, env)
                elif t in (ast.With, ast.AsyncWith):
                    for it in n.items:
                        if isinstance(it.optional_vars, ast.Name):
                            env.setdefault(it.optional_vars.id, []).append(("expr", it.context_expr))
                        elif it.optional_vars is not None:
                            self._opaque(it.optional_vars, env)
                elif t is ast.ExceptHandler and n.name:
                    env.setdefault(n.name, []).append(("opaque",))
                elif t is ast.Import:
                    for a in n.names:
                        nm = a.asname or a.name.split(".")[0]
                        env.setdefault(nm, []).append(("import", ("mod", a.name if a.asname else nm)))
                elif t is ast.ImportFrom:
                    mod = self.prog.mods[f.module]
                    base = mod.rel(n.level, n.module)
                    for a in n.names:
                        if base and a.name != "*":
                            env.setdefault(a.asname or a.name, []).append(("import", ("from", base, a.name)))
                elif t in (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef) and n is not d:
                    env.setdefault(n.name, []).append(("opaque",))
                elif t is ast.Global:
                    glob.update(n.names)
                elif t is ast.MatchAs and n.name:
                    env.setdefault(n.name, []).append(("opaque",))
                elif t is ast.MatchStar and n.name:
                    env.setdefault(n.name, []).append(("opaque",))
        f.env = {k: v for k, v in env.items() if k not in glob}
        return f.env

    @staticmethod
    def _opaque(target: ast.expr, env: dict) -> None:
        for n in ast.walk(target):
            if isinstance(n, ast.Name):
                env.setdefault(n.id, []).append(("opaque",))

    def local_values(self, f: Func, name: str) -> tuple:
        def calc():
            mod = self.prog.mods[f.module]
            fctx = Ctx(mod, f, None)
            out: list = []
            for d in self.env(f)[name]:
                k = d[0]
                if k == "expr":
                    out += self.ev(d[1], fctx, base=True)
                elif k == "ann":
                    out += self.ann_values(d[1], fctx)
                elif k == "self":
                    out.append(("inst", mod.name, d[1], False))
                elif k == "cls":
                    out.append(("cls", mod.name, d[1], False))
                elif k == "import":
                    out += self.resolve_binding(mod, d[1])
            return tuple(_dedupe(out))
        return self._cached("local", (f.module, f.qualname, name), calc)

    def name_values(self, name: str, ctx: Ctx) -> list:
        if ctx.func is not None:
            env = self.env(ctx.func)
            if name in env:
                return list(self.local_values(ctx.func, name))
        vals = list(self.module_attr(ctx.mod.name, name))
        if not vals and name in _BUILTINS:
            vals = [("builtin", name)]
        return vals

    def is_builtin(self, name: str, ctx: Ctx) -> bool:
        if ctx.func is not None and name in self.env(ctx.func):
            return False
        return name in _BUILTINS and not self.module_attr(ctx.mod.name, name)

    # -------------------------------------------------- attribute access
    def attr_of(self, bv: list, attr: str, ctx: Ctx) -> list:
        out: list = []
        for v in bv:
            k = v[0]
            if k == "mod":
                out += self.module_attr(v[1], attr)
            elif k == "ext":
                out.append(("ext", f"{v[1]}.{attr}"))
            elif k == "cls":
                key = (v[1], v[2])
                out += [("func", f.module, f.qualname) for f in self.find_methods(key, attr, cha=not v[3])]
                nested = self.prog.mods[v[1]].classes.get(f"{v[2]}.{attr}")
                if nested is not None:
                    out.append(("cls", v[1], nested.qualname, True))
                out += self.attr_types(key, attr)
            elif k == "inst":
                key = (v[1], v[2])
                fs = self.find_methods(key, attr, cha=not v[3])
                for f in fs:
                    if f.is_prop:                       # attribute access runs the getter
                        if ctx.facts is not None:
                            ctx.facts.edge((f.module, f.qualname), FIRM)
                        out += self.returns(f)
                    else:
                        out.append(("func", f.module, f.qualname))
                if not fs:
                    out += self.attr_types(key, attr)
            elif k == "super":
                for ck in self.mro((v[1], v[2]))[1:]:
                    cc = self.cls(ck)
                    if attr in cc.methods:
                        out.append(("func", cc.module, cc.methods[attr]))
                        break
        return _dedupe(out)

    def refs(self, vals: list, ctx: Ctx) -> None:
        """A function or class value that appears in code is "address taken": edge to the function, or to
        the constructor of the class.  A call is the same thing plus using the result."""
        fa = ctx.facts
        if fa is None:
            return
        for v in vals:
            if v[0] == "func":
                fa.edge((v[1], v[2]), FIRM)
            elif v[0] == "cls":
                key = (v[1], v[2])
                for name in ("__init__", "__new__", "__post_init__"):
                    for f in self.find_methods(key, name, cha=not v[3]):
                        fa.edge((f.module, f.qualname), FIRM)
                for ck in self.mro(key):        # implicit callers of protocol methods and properties: weak
                    c = self.cls(ck)
                    for name, q in c.methods.items():
                        if name in _PROTOCOL or self.func(c.module, q).is_prop:
                            fa.edge((c.module, q), WEAK)

    # -------------------------------------------------- evaluation
    def ev(self, e: ast.expr, ctx: Ctx, base: bool = False) -> list:
        """Values of expression `e`; records edges (unless silent).  `base` = used only as the receiver of an
        attribute access, so naming a class or function there is not a reference to it."""
        t = type(e)
        if t is ast.Name:
            if not isinstance(e.ctx, ast.Load):
                return []
            vals = self.name_values(e.id, ctx)
        elif t is ast.Attribute:
            bv = self.ev(e.value, ctx, base=True)
            if not isinstance(e.ctx, ast.Load):
                return []
            vals = self.attr_of(bv, e.attr, ctx)
        elif t is ast.Call:
            return self.call(e, ctx)
        elif t is ast.Constant or t is ast.JoinedStr:
            if t is ast.JoinedStr:
                self.children(e, ctx)
            return [("builtin", "const")]
        elif t is ast.IfExp:
            self.ev(e.test, ctx)
            return _dedupe(self.ev(e.body, ctx, base) + self.ev(e.orelse, ctx, base))
        elif t is ast.BoolOp:
            return _dedupe([v for x in e.values for v in self.ev(x, ctx, base)])
        elif t is ast.NamedExpr or t is ast.Await or t is ast.Starred:
            return self.ev(e.value, ctx, base)
        elif t is ast.Subscript:
            if isinstance(e.value, ast.Call) and isinstance(e.value.func, ast.Name) and e.value.func.id in ("globals", "vars") \
                    and self.is_builtin(e.value.func.id, ctx):
                self.hazard("H2", "lookup", ctx)
            vals = self.ev(e.value, ctx, base=True)
            self.ev(e.slice, ctx)
            vals = [v for v in vals if v[0] == "cls"]   # Generic[T], Base[int] keep the class
            if not base:
                self.refs(vals, ctx)
            return vals
        elif t is ast.Lambda:
            for d in e.args.defaults + [k for k in e.args.kw_defaults if k is not None]:
                self.ev(d, ctx)
            self.ev(e.body, ctx)
            return []
        elif t in (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp):
            self.children(e, ctx)
            return [("builtin", t.__name__)]
        else:
            self.children(e, ctx)
            return []
        if not base:
            self.refs(vals, ctx)
        return vals

    def children(self, e: ast.AST, ctx: Ctx) -> None:
        for c in ast.iter_child_nodes(e):
            if isinstance(c, ast.expr):
                self.ev(c, ctx)
            elif isinstance(c, ast.comprehension):
                self.ev(c.iter, ctx)
                for i in c.ifs:
                    self.ev(i, ctx)
            elif isinstance(c, ast.keyword):
                self.ev(c.value, ctx)

    def hazard(self, kind: str, detail: str | None, ctx: Ctx) -> None:
        if ctx.facts is not None:
            ctx.facts.hazards.append((kind, detail))

    def import_chain(self, name: str):
        """Module nodes executed by `import name`: every parent package, then the module."""
        parts = name.split(".")
        for i in range(1, len(parts) + 1):
            p = ".".join(parts[:i])
            if p in self.prog.files:
                yield p

    def call(self, e: ast.Call, ctx: Ctx) -> list:
        f = e.func
        if isinstance(f, ast.Name) and self.is_builtin(f.id, ctx):
            r = self.builtin_call(f.id, e, ctx)
            if r is not None:
                return r
        if isinstance(f, ast.Attribute):
            bv = self.ev(f.value, ctx, base=True)
            vals = self.attr_of(bv, f.attr, ctx)
            if not bv:
                self.weak(f.attr, ctx)
            self.refs(vals, ctx)
        else:
            vals = self.ev(f, ctx)
        for a in e.args:
            self.ev(a, ctx)
        for k in e.keywords:
            self.ev(k.value, ctx)
        out: list = []
        for v in vals:
            k = v[0]
            if k == "cls":
                out.append(("inst", v[1], v[2], v[3]))
            elif k == "func":
                out += self.returns(self.func(v[1], v[2]))
                self.known_call(f"{v[1]}.{v[2]}", e, ctx)
            elif k == "inst":
                self.refs(self.attr_of([v], "__call__", ctx), ctx)
            elif k == "ext":
                self.known_call(v[1], e, ctx)
            elif k == "builtin" and v[1] in _BUILTIN_VALUE:
                out.append(("builtin", v[1]))
        return _dedupe(out)

    def weak(self, name: str, ctx: Ctx) -> None:
        """`x.name(...)` with unknown receiver type: guess by method name (SPEC 5.6, weak edges)."""
        fa = ctx.facts
        if fa is None:
            return
        cands = self.methods_by_name().get(name, ())
        if not cands:
            return
        if len(cands) > MAX_CANDIDATES:
            fa.mega.add(name)
            return
        for n in cands:
            fa.edge(n, WEAK)

    def const_str(self, e: ast.expr | None, ctx: Ctx, depth: int = 0) -> tuple[str, bool] | None:
        """(text, complete) of a string expression: a constant, a module-level constant name, an f-string or
        `"a" + x`.  `complete` is False when only a leading part is known (`"plugins." + name` -> ("plugins.", False))."""
        if e is None or depth > 3:
            return None
        if isinstance(e, ast.Constant):
            return (e.value, True) if isinstance(e.value, str) else None
        if isinstance(e, ast.Name):
            if ctx.func is not None and e.id in self.env(ctx.func):
                return None
            b = ctx.mod.bindings.get(e.id, ())
            if len(b) == 1 and b[0][0] == "expr":
                return self.const_str(b[0][1], ctx, depth + 1)
            return None
        if isinstance(e, ast.JoinedStr):
            text = ""
            for v in e.values:
                part = self.const_str(v.value if isinstance(v, ast.FormattedValue) else v, ctx, depth + 1)
                if part is None or not part[1]:
                    return (text + (part[0] if part else ""), False)
                text += part[0]
            return (text, True)
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            left = self.const_str(e.left, ctx, depth + 1)
            if left is None or not left[1]:
                return left
            right = self.const_str(e.right, ctx, depth + 1)
            return (left[0], False) if right is None else (left[0] + right[0], right[1])
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mod) and isinstance(e.left, ast.Constant) and isinstance(e.left.value, str):
            return (e.left.value.split("%")[0], False)
        return None

    def known_call(self, dotted: str, e: ast.Call, ctx: Ctx) -> None:
        """Calls that load code chosen at run time (hazard H1).  detail = "<sub>:<what is known about the target>"."""
        if dotted in _H1_SCAN:
            self.hazard("H1", "scan:*", ctx)
            return
        entry = dotted in _H1_ENTRY
        if not (entry or dotted in _H1_IMPORT):
            return
        arg = e.args[0] if e.args else next((k.value for k in e.keywords if k.arg in ("group", "name")), None)
        got = self.const_str(arg, ctx)
        sub = "entry" if entry else "import"
        if got is None:
            self.hazard("H1", f"{sub}:*", ctx)
        elif got[1]:
            self.hazard("H1", f"{sub}:{got[0]}", ctx)
            if sub == "import" and ctx.facts is not None:      # the module is loaded for sure: a firm import edge
                for p in self.import_chain(got[0]):
                    ctx.facts.edge((p, MODULE), FIRM)
        else:
            self.hazard("H1", f"{sub}-prefix:{got[0]}", ctx)

    def dispatch_on(self, bv: list, name_expr: ast.expr, ctx: Ctx) -> None:
        """`getattr(obj, "visit_" + kind)` on an object of a known class: weak edges to the methods (own, inherited,
        overriding) whose names start with the part of the name that is known (the visitor idiom)."""
        fa = ctx.facts
        if fa is None:
            return
        got = self.const_str(name_expr, ctx)
        prefix = got[0] if got else ""
        for v in bv:
            for ck in list(self.mro((v[1], v[2]))) + self.subclasses((v[1], v[2])):
                c = self.cls(ck)
                for name, q in c.methods.items():
                    if name.startswith(prefix):
                        fa.edge((c.module, q), WEAK)
                mctx = self.mod_ctx(self.prog.mods[c.module])
                for name, exprs in c.class_attrs.items():      # `visit_If = visit_Block = _simple_visit` aliases
                    if name.startswith(prefix):
                        for e in exprs:
                            for fv in self.ev(e, mctx, base=True):
                                if fv[0] == "func":
                                    fa.edge((fv[1], fv[2]), WEAK)

    def builtin_call(self, name: str, e: ast.Call, ctx: Ctx) -> list | None:
        a = e.args
        if name == "super":
            if ctx.func is not None and ctx.func.cls is not None:
                return [("super", ctx.func.module, ctx.func.cls)]
            return []
        if name in ("isinstance", "issubclass"):
            if a:
                self.ev(a[0], ctx)
            return [("builtin", "bool")]
        if name in ("getattr", "setattr", "hasattr", "delattr") and len(a) >= 2:
            const = a[1].value if isinstance(a[1], ast.Constant) and isinstance(a[1].value, str) else None
            bv = self.ev(a[0], ctx, base=True)
            for x in a[2:]:
                self.ev(x, ctx)
            if const is not None:       # getattr(x, "m") is x.m
                vals = self.attr_of(bv, const, ctx)
                if name == "getattr":
                    self.refs(vals, ctx)
                    return vals
                return []
            self.ev(a[1], ctx)
            # only a lookup can hand back something that is then called; hasattr/setattr/delattr execute no
            # lookup result (a property getter run by hasattr is ignored), so they are not hazards
            if name == "getattr":
                if bv and all(v[0] in ("inst", "cls") for v in bv):
                    self.dispatch_on(bv, a[1], ctx)         # receiver type known: only its own methods can be found
                else:
                    self.hazard("H2", "lookup", ctx)
            return []
        if name in ("eval", "exec", "compile"):
            self.children(e, ctx)
            self.hazard("H2", "code", ctx)
            return []
        if name == "__import__":
            self.children(e, ctx)
            self.known_call("importlib.import_module", e, ctx)
            return []
        if name == "type" and len(a) == 3:
            self.children(e, ctx)
            if not (isinstance(a[1], ast.Tuple) and all(isinstance(x, (ast.Name, ast.Attribute)) for x in a[1].elts)):
                self.hazard("H2", "code", ctx)
            return []
        return None

    # -------------------------------------------------- statements
    def stmts(self, body, ctx: Ctx, prefix: str | None, main: bool = False) -> None:
        for s in body:
            self.stmt(s, ctx, prefix, main)

    def stmt(self, s: ast.stmt, ctx: Ctx, prefix: str | None, main: bool) -> None:
        t = type(s)
        fa = ctx.facts
        if t is ast.Import:
            if fa is not None:
                for a in s.names:
                    for p in self.import_chain(a.name):
                        fa.edge((p, MODULE), FIRM)
        elif t is ast.ImportFrom:
            if fa is not None:
                base = ctx.mod.rel(s.level, s.module)
                if base:
                    for p in self.import_chain(base):
                        fa.edge((p, MODULE), FIRM)
                    for a in s.names:
                        if a.name != "*":
                            for p in self.import_chain(f"{base}.{a.name}"):
                                fa.edge((p, MODULE), FIRM)
        elif t is ast.FunctionDef or t is ast.AsyncFunctionDef:
            for d in s.decorator_list:
                self.ev(d, ctx)
            for d in s.args.defaults + [k for k in s.args.kw_defaults if k is not None]:
                self.ev(d, ctx)
            if prefix is not None:
                # the decorator receives the function: it may register or call it later (Flask routes, click commands)
                if fa is not None and s.decorator_list and not all(deco_name(d) in _BENIGN_DECO for d in s.decorator_list):
                    fa.edge((ctx.mod.name, prefix + s.name), FIRM)
            else:                                        # nested def: folded into the enclosing node
                self.stmts(s.body, ctx, None, main)
        elif t is ast.ClassDef:
            for d in s.decorator_list:
                self.ev(d, ctx)
            for kw in s.keywords:
                self.ev(kw.value, ctx)
            self.stmts(s.body, ctx, None if prefix is None else f"{prefix}{s.name}.", main)
        elif t is ast.If:
            if is_type_checking(s.test):
                self.stmts(s.orelse, ctx, prefix, main)
                return
            self.ev(s.test, ctx)
            if prefix is not None and ctx.func is None and not main and is_main_guard(s.test):
                self.stmts(s.orelse, ctx, prefix, main)   # the guarded block belongs to the <main> node
                return
            self.stmts(s.body, ctx, prefix, main)
            self.stmts(s.orelse, ctx, prefix, main)
        elif t in (ast.With, ast.AsyncWith):
            for it in s.items:
                for v in self.ev(it.context_expr, ctx):
                    if v[0] == "inst":
                        self.refs(self.attr_of([v], "__enter__", ctx) + self.attr_of([v], "__exit__", ctx), ctx)
                if it.optional_vars is not None:
                    self.ev(it.optional_vars, ctx)
            self.stmts(s.body, ctx, prefix, main)
        else:
            for fname, val in ast.iter_fields(s):
                if fname in ("annotation", "returns", "type_comment"):
                    continue
                items = val if isinstance(val, list) else [val]
                for x in items:
                    if isinstance(x, ast.stmt):
                        self.stmt(x, ctx, prefix, main)
                    elif isinstance(x, ast.expr):
                        self.ev(x, ctx)
                    elif isinstance(x, ast.ExceptHandler):
                        self.stmts(x.body, ctx, prefix, main)
                    elif isinstance(x, ast.match_case):
                        if x.guard is not None:
                            self.ev(x.guard, ctx)
                        self.stmts(x.body, ctx, prefix, main)

    # -------------------------------------------------- nodes
    def expand(self, n: Node) -> Facts:
        r = self._facts.get(n)
        if r is not None:
            return r
        r = self._facts[n] = Facts()
        m, q = n
        mod = self.prog.mods.get(m)
        if mod is None:                         # unparsable file: reached, nothing known about its body
            return r
        self._work = 0
        self._tmp.clear()
        try:
            self._expand(n, mod, r)
        except RecursionError:
            # Python's stack ran out inside type inference.  What was recorded so far stays; the rest of the body is
            # unknown, which is the same as dynamic code (H2) for the distribution this node belongs to.
            r.hazards.append(("H2", "code"))
            self.recursion_errors.append(n)
        return r

    def _expand(self, n: Node, mod: Module, r: Facts) -> None:
        m, q = n
        if q == MODULE:
            parent = m.rpartition(".")[0]
            for p in self.import_chain(parent) if parent else ():
                r.edge((p, MODULE), FIRM)
            self.stmts(mod.tree.body, Ctx(mod, None, r), "")
        elif q == MAIN:
            for blk in mod.main_blocks:
                self.stmts(blk.body, Ctx(mod, None, r), "", main=True)
        else:
            f = mod.funcs.get(q)                # a manual --entry may name a function that does not exist
            for d in f.defs if f else ():
                self.stmts(d.body, Ctx(mod, f, r), None)


class CallGraph:
    """Reachability over the lazily expanded graph, with witness paths."""

    def __init__(self, prog: Program, max_edges: int = 2_000_000, max_seconds: float = 600.0):
        self.prog, self.an = prog, Analyzer(prog)
        self.max_edges, self.max_seconds = max_edges, max_seconds
        self.firm: dict[Node, Node | None] = {}
        self.weak: dict[Node, Node | None] = {}
        self.exceeded: str | None = None
        self.n_edges = 0

    def _bfs(self, entries: list[Node], allow_weak: bool, t0: float) -> dict[Node, Node | None]:
        parent: dict[Node, Node | None] = {e: None for e in entries}
        q = deque(entries)
        seen_edges = 0
        while q:
            n = q.popleft()
            try:
                facts = self.an.expand(n)
            except BudgetExceeded:             # one node alone used the rest of the time budget
                self.exceeded = "seconds"
                break
            seen_edges += len(facts.edges)
            for t, s in facts.edges.items():
                if s == WEAK and not allow_weak:
                    continue
                if t not in parent:
                    parent[t] = n
                    q.append(t)
            if seen_edges > self.max_edges or time.perf_counter() - t0 > self.max_seconds:
                self.exceeded = "edges" if seen_edges > self.max_edges else "seconds"
                break
        return parent

    def run(self, entries: list[Node]) -> None:
        t0 = time.perf_counter()
        self.an.deadline = t0 + self.max_seconds
        self.firm = self._bfs(entries, False, t0)
        if not self.exceeded:
            self.weak = self._bfs(entries, True, t0)
        else:
            self.weak = dict(self.firm)
        self.n_edges = sum(len(f.edges) for f in self.an._facts.values())

    def witness(self, n: Node, weak: bool = False) -> list[str]:
        parent = self.weak if weak else self.firm
        path: list[str] = []
        while n is not None:
            path.append(f"{n[0]}:{n[1]}")
            n = parent[n]
        return path[::-1]

    def stats(self) -> dict:
        return {"nodes": len(self.weak), "edges": self.n_edges, "modules": len(self.prog.mods),
                "parse_errors": len(self.prog.errors), "exceeded": self.exceeded,
                "recursion_errors": len(self.an.recursion_errors)}
