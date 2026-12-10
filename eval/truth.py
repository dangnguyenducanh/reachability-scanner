"""Dynamic ground truth lookups: which symbols did the tests execute?  (data written by eval/ground_truth.py)"""
from __future__ import annotations

import ast
import gzip
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import sys

sys.path.insert(0, str(ROOT / "src"))
DATA = ROOT / "data"
PKGSRC = DATA / "cache" / "pkgsrc"

from reachscan.sources import module_files  # noqa: E402
from reachscan.symbols import function_spans, parse  # noqa: E402


def body_lines(fn: ast.AST) -> set[int]:
    """Lines of the statements inside a function body: not the `def` and decorator lines, not a leading docstring (SPEC 5.9.5)."""
    body = list(fn.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return {n.lineno for st in body for n in ast.walk(st) if isinstance(n, ast.stmt)}


class Truth:
    """Executed lines of one repository (data/gt/<id>/executed.json.gz) and symbol lookups against them."""

    def __init__(self, id_: str):
        f = DATA / "gt" / id_ / "executed.json.gz"
        self.ok = f.exists()
        self.lines, self.sha = ({}, {})
        if self.ok:
            with gzip.open(f, "rt") as fh:
                d = json.load(fh)
            self.lines, self.sha = d["lines"], d["sha"]
        self._file_cache: dict[tuple[str, str, str], tuple | None] = {}

    def _site_key(self, module: str) -> str | None:
        rel = module.replace(".", "/")
        for k in (f"site:{rel}.py", f"site:{rel}/__init__.py"):
            if k in self.lines:
                return k
        return None

    def _file(self, pkg: str, version: str, module: str):
        """-> (parsed spans by qualname, path text sha16, executed key or None) of the unpacked wheel's file, or None"""
        ck = (pkg, version, module)
        if ck not in self._file_cache:
            dest = PKGSRC / pkg / version
            files = module_files(dest) if dest.is_dir() else {}
            rel = files.get(module)
            if rel is None:
                self._file_cache[ck] = None
            else:
                raw = (dest / rel).read_bytes()
                try:
                    spans = {s.qualname: s for s in function_spans(parse(raw.decode("utf-8", "replace")))}
                except SyntaxError:
                    spans = {}
                self._file_cache[ck] = (spans, hashlib.sha256(raw).hexdigest()[:16], self._site_key(module))
        return self._file_cache[ck]

    def symbol(self, pkg: str, version: str, sym: dict) -> str:
        """'executed' | 'not_executed' | 'file_mismatch' (the wheel parsed here is not the file the tests ran) | 'no_data'"""
        if not self.ok:
            return "no_data"
        info = self._file(pkg, version, sym["module"])
        if info is None:
            return "no_data"
        spans, sha, key = info
        if key is None:
            return "not_executed"            # the module never ran, so no function of it did
        if self.sha.get(key) not in (None, sha):
            return "file_mismatch"
        ex = set(self.lines[key])
        if sym["kind"] == "module":
            return "executed" if ex else "not_executed"
        span = spans.get(sym["qualname"])
        if span is None:
            return "no_data"
        return "executed" if body_lines(span.node) & ex else "not_executed"




def dependency_functions(truth: "Truth", pins, cg, cap: int = 30000) -> dict:
    """Function-level soundness of a call graph on the dependencies: every function of an installed pin whose body a test
    executed is a function the static graph (built from the test entry points) ought to reach.
    `pins` = (name, version) pairs; `cg` has `.firm` and `.weak` sets of (module, qualname).  Counts are of functions,
    `missed` lists those in neither set (capped), with whether the module itself was reached."""
    from reachscan.callgraph import MODULE

    mods: dict[str, tuple[str, str, Path]] = {}
    for name, version in pins:
        dest = PKGSRC / name / version
        if dest.is_dir():
            for m, rel in module_files(dest).items():
                mods.setdefault(m, (name, version, dest / rel))
    executed = firm = any_ = mismatched = 0
    missed: list[list] = []
    by_pkg: dict[str, list[int]] = {}           # distribution -> [executed, reached firm, reached firm or weak]
    for key, lines in truth.lines.items():
        if not key.startswith("site:") or not key.endswith(".py"):
            continue
        mod = key[5:-3].replace("/", ".")
        if mod.endswith(".__init__"):
            mod = mod[:-9]
        info = mods.get(mod)
        if info is None:
            continue
        name, version, path = info
        raw = path.read_bytes()
        if truth.sha.get(key) not in (None, hashlib.sha256(raw).hexdigest()[:16]):
            mismatched += 1
            continue
        try:
            spans = function_spans(parse(raw.decode("utf-8", "replace")))
        except SyntaxError:
            continue
        ex = set(lines)
        reached_mod = (mod, MODULE) in cg.weak
        for sp in spans:
            if body_lines(sp.node) & ex:
                executed += 1
                node = (mod, sp.qualname)
                firm += node in cg.firm
                c = by_pkg.setdefault(name, [0, 0, 0])
                c[0] += 1
                c[1] += node in cg.firm
                c[2] += node in cg.weak
                if node in cg.weak:
                    any_ += 1
                elif len(missed) < cap:
                    missed.append([name, version, mod, sp.qualname, reached_mod])
    return {"executed": executed, "reached_firm": firm, "reached_firm_or_weak": any_, "files_changed": mismatched, "by_package": by_pkg, "missed": missed}
