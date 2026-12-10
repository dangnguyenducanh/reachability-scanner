"""Entry points of the analysed project (SPEC 5.7).  Nothing is imported or executed: files are only parsed.

Modes
  prod     console scripts, __main__.py, `if __name__ == "__main__"` blocks, Django manage/wsgi/asgi/urls,
           decorated web handlers and CLI commands; falls back to `library` if none exists
  library  every public function, class and method of the project's own packages
  tests    test functions, test classes, fixtures, conftest hooks (the question the dynamic ground truth answers)
  manual   `--entry module:func`
"""
from __future__ import annotations

import ast
import configparser
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .callgraph import MAIN, MODULE, Node, Program, deco_name, is_main_guard
from .fixes import skip_path
from .symbols import function_spans

_ROUTE_DECOS = {"route", "get", "post", "put", "delete", "patch", "head", "options", "websocket", "api_route",
                "middleware", "errorhandler", "before_request", "after_request", "command", "group", "callback",
                "task", "shared_task", "on_event", "listener"}
_DJANGO_FILES = {"manage.py", "wsgi.py", "asgi.py", "urls.py"}
_SKIP_DIRS = {".git", "__pycache__", "node_modules", "site-packages", ".tox", ".nox", ".eggs", "build", "dist",
              ".mypy_cache", ".pytest_cache", ".ruff_cache"}
_TEST_DIR = re.compile(r"(^|/)(tests?|testing)(/|$)")
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TESTCASE_HOOKS = {"setUp", "tearDown", "setUpClass", "tearDownClass", "setUpModule", "tearDownModule"}


@dataclass
class Entries:
    mode: str
    nodes: list[Node] = field(default_factory=list)
    why: dict[Node, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def add(self, n: Node, why: str) -> None:
        if n not in self.why:
            self.nodes.append(n)
            self.why[n] = why
        if n[1] not in (MODULE, MAIN) and (n[0], MODULE) not in self.why:   # running a function imports its module first
            self.nodes.append((n[0], MODULE))
            self.why[(n[0], MODULE)] = "imported by an entry"

    def to_dict(self, limit: int = 100) -> dict:
        items = [f"{m}:{q} ({self.why[(m, q)]})" for m, q in self.nodes[:limit]]
        return {"mode": self.mode, "count": len(self.nodes), "items": items, "notes": self.notes}


def project_roots(root: Path) -> list[Path]:
    """Directories whose subfolders are importable top-level packages: `src`-style folders named in the
    project's build configuration, then the usual `src/` and `lib/`, then the repository root."""
    found: list[Path] = []
    pp = root / "pyproject.toml"
    if pp.is_file():
        try:
            t = tomllib.loads(pp.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError):
            t = {}
        tool = t.get("tool", {})
        st = tool.get("setuptools", {})
        found += [str(v) for k, v in st.get("package-dir", {}).items() if k == ""]
        found += [str(w) for w in st.get("packages", {}).get("find", {}).get("where", [])] if isinstance(st.get("packages"), dict) else []
        for p in tool.get("poetry", {}).get("packages", []) or []:
            if isinstance(p, dict) and p.get("from"):
                found.append(str(p["from"]))
        for p in tool.get("hatch", {}).get("build", {}).get("targets", {}).get("wheel", {}).get("packages", []) or []:
            if isinstance(p, str) and "/" in p:
                found.append(p.rsplit("/", 1)[0])
    out: list[Path] = []
    for rel in found + ["src", "lib"]:
        d = (root / rel).resolve()
        # a folder that is itself a package (has __init__.py) is not a source root
        if d.is_dir() and not (d / "__init__.py").exists() and d != root.resolve() and d not in out and root.resolve() in d.parents:
            out.append(d)
    out.append(root.resolve())
    return out


def project_modules(root: Path) -> dict[str, Path]:
    """Every importable .py file of the project: module name -> file (first matching root wins)."""
    roots = project_roots(root)
    out: dict[str, Path] = {}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")
                         and not (Path(dirpath) / d / "pyvenv.cfg").exists())
        for f in sorted(files):
            if not f.endswith(".py"):
                continue
            path = (Path(dirpath) / f).resolve()
            for r in roots:
                if r in path.parents:
                    parts = list(path.relative_to(r).with_suffix("").parts)
                    if parts[-1] == "__init__":
                        parts.pop()
                    if parts and all(_IDENT.match(p) for p in parts):
                        out.setdefault(".".join(parts), path)
                    break
    return out


def _rel(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def _scripts(root: Path) -> list[tuple[str, str]]:
    """(name, "module:func") from pyproject, setup.cfg and setup.py (literal arguments only)."""
    out: list[tuple[str, str]] = []

    def take(d) -> None:
        if isinstance(d, dict):
            out.extend((str(k), str(v)) for k, v in d.items() if isinstance(v, str))

    pp = root / "pyproject.toml"
    if pp.is_file():
        try:
            t = tomllib.loads(pp.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError):
            t = {}
        take(t.get("project", {}).get("scripts"))
        take(t.get("project", {}).get("gui-scripts"))
        take(t.get("tool", {}).get("poetry", {}).get("scripts"))
    cfg = root / "setup.cfg"
    if cfg.is_file():
        cp = configparser.ConfigParser(interpolation=None)
        try:
            cp.read(cfg, encoding="utf-8")
            raw = cp.get("options.entry_points", "console_scripts", fallback="")
            for line in raw.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    out.append((k.strip(), v.strip()))
        except (configparser.Error, UnicodeDecodeError):
            pass
    sp = root / "setup.py"
    if sp.is_file():
        try:
            tree = ast.parse(sp.read_text(encoding="utf-8", errors="replace"))
        except (SyntaxError, ValueError):
            tree = None
        for n in ast.walk(tree) if tree else ():
            if isinstance(n, ast.Call) and deco_name(n.func) == "setup":
                for kw in n.keywords:
                    if kw.arg == "entry_points":
                        try:
                            ep = ast.literal_eval(kw.value)
                        except (ValueError, SyntaxError):
                            continue
                        lines = ep.get("console_scripts", []) if isinstance(ep, dict) else []
                        for line in [lines] if isinstance(lines, str) else lines:
                            if "=" in str(line):
                                k, v = str(line).split("=", 1)
                                out.append((k.strip(), v.strip()))
    return out


def _parse_target(spec: str) -> tuple[str, str] | None:
    m = re.match(r"^\s*([\w.]+)\s*:\s*(<module>|<main>|[\w.]+)", spec)
    return (m.group(1), m.group(2)) if m else None


def _funcs_of(prog: Program, mod: str):
    """(qualname, def node) of every outermost def of a project module, without registering it in the parse set."""
    t = prog.tree(mod)
    if t is None:
        return
    for sp in function_spans(t[0]):
        yield sp.qualname, sp.node


def find_entries(prog: Program, root: Path, mode: str, manual: list[str] | None = None) -> Entries:
    project = sorted(n for n, f in prog.files.items() if f.dist is None)
    if manual:
        e = Entries("manual")
        for spec in manual:
            tgt = _parse_target(spec)
            if tgt and tgt[0] in prog.files:
                e.add((tgt[0], tgt[1]), "--entry")
            else:
                e.notes.append(f"--entry {spec}: module not found in the project")
        return e
    if mode == "tests":
        return _tests(prog, root, project)
    if mode == "library":
        return _library(prog, root, project)
    e = Entries("prod")
    for name, spec in _scripts(root):
        tgt = _parse_target(spec)
        if tgt and tgt[0] in prog.files:
            e.add((tgt[0], tgt[1]), f"console script {name}")
    for name in project:
        f = prog.files[name]
        rel = _rel(root, f.path)
        if skip_path(rel):
            continue
        base = f.path.name
        if base == "__main__.py" or base in _DJANGO_FILES:
            e.add((name, MODULE), "__main__.py" if base == "__main__.py" else f"django {base}")
            if base == "__main__.py":
                e.add((name, MAIN), "__main__.py")
            continue
        t = prog.tree(name)
        if t is None:
            continue
        tree = t[0]
        if any(isinstance(n, ast.If) and is_main_guard(n.test) for n in tree.body):
            e.add((name, MODULE), "script")
            e.add((name, MAIN), "script")
        for q, d in _funcs_of(prog, name):
            for dec in d.decorator_list:
                if deco_name(dec) in _ROUTE_DECOS:
                    e.add((name, q), f"@{deco_name(dec)}")
                    break
    if not e.nodes:
        lib = _library(prog, root, project)
        lib.notes.append("no console script, __main__, web route or CLI command found: analysed as a library")
        return lib
    return e


def _library(prog: Program, root: Path, project: list[str]) -> Entries:
    e = Entries("library")
    for name in project:
        rel = _rel(root, prog.files[name].path)
        if skip_path(rel) or any(p.startswith("_") for p in name.split(".")):
            continue
        t = prog.tree(name)
        if t is None:
            continue
        e.add((name, MODULE), "public module")
        for q, _d in _funcs_of(prog, name):
            parts = q.split(".")
            if all(not p.startswith("_") or (p.startswith("__") and p.endswith("__")) for p in parts):
                e.add((name, q), "public")
    return e


def _tests(prog: Program, root: Path, project: list[str]) -> Entries:
    e = Entries("tests")
    for name in project:
        f = prog.files[name]
        rel = _rel(root, f.path)
        base = f.path.name
        in_tests = bool(_TEST_DIR.search(rel)) or base.startswith("test_") or base.endswith("_test.py") or base == "conftest.py"
        if not in_tests:
            continue
        t = prog.tree(name)
        if t is None:
            continue
        tree = t[0]
        e.add((name, MODULE), "test module")
        classes: dict[str, ast.ClassDef] = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)}
        for q, d in _funcs_of(prog, name):
            leaf = q.rsplit(".", 1)[-1]
            owner = q.rpartition(".")[0]
            decos = {deco_name(x) for x in d.decorator_list}
            if "fixture" in decos:
                e.add((name, q), "fixture")
            elif base == "conftest.py" and leaf.startswith("pytest_"):
                e.add((name, q), "pytest hook")
            elif owner == "" and leaf.startswith("test"):
                e.add((name, q), "test function")
            elif owner and leaf.startswith("test") and owner.split(".")[-1] in classes:
                e.add((name, q), "test method")
            elif owner and leaf in _TESTCASE_HOOKS:
                e.add((name, q), "unittest hook")
    return e
