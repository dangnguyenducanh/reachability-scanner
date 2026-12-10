"""Root-cause classes of the false negatives (SPEC 6.4): positives (a test executed the vulnerable function) that a
configuration labels `unreachable`.

    python eval/classify_fn.py results/false_negatives.csv      # rewrites the file in place, writes <name>_classes.csv

The classes come from the source of the executed function, in this order (first match wins):
  unmodelled dunder      the function is a protocol method other than __init__/__new__ (`__enter__`, `__getitem__`, ...);
  property               it is a property getter/setter or cached_property: attribute access calls it, `x.attr` is not a call;
  metaclass              its class is built with a metaclass keyword;
  module not imported    the module (or package) is never imported by reached code: `package-not-imported` / `module-not-imported`;
  unresolved call site   some call `name(...)` / `obj.name(...)` exists in the distribution or the project, but the call graph
                         could not bind it (receiver type, re-export, registry);
  no static call site    nothing in the code calls it by name: called from C code, the standard library, a callback table or
                         through a run-time string.
These are my reading of the evidence printed in the `evidence` column, not a proof; each is a first cause, not the only one.
"""
from __future__ import annotations

import ast
import collections
import csv
import functools
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "eval"))

from evaluate import PKGSRC  # noqa: E402
from reachscan.entrypoints import project_modules  # noqa: E402
from reachscan.sources import module_files  # noqa: E402
from reachscan.symbols import function_spans, parse  # noqa: E402

PROPS = {"property", "cached_property", "setter", "getter", "deleter", "lazy_property"}
OK_DUNDER = {"__init__", "__new__"}


def decorators(node: ast.AST) -> set[str]:
    out = set()
    for d in getattr(node, "decorator_list", []):
        e = d.func if isinstance(d, ast.Call) else d
        out.add(e.attr if isinstance(e, ast.Attribute) else e.id if isinstance(e, ast.Name) else "")
    return out


@functools.lru_cache(maxsize=20000)
def called_names(path: Path) -> dict[str, int]:
    """simple name -> first line of a call `name(...)` / `obj.name(...)` in the file (cached: classification asks per function)"""
    try:
        tree = parse(path.read_text(errors="replace"))
    except (SyntaxError, OSError):
        return {}
    out: dict[str, int] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            fn = n.func
            nm = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else None
            if nm:
                out.setdefault(nm, n.lineno)
    return out


def call_sites(files: list[Path], name: str, limit: int = 3) -> list[str]:
    hits = []
    for f in files:
        line = called_names(f).get(name)
        if line:
            hits.append(f"{f.name}:{line}")
            if len(hits) >= limit:
                break
    return hits


def classify(row: dict) -> tuple[str, str]:
    sym = row["symbols"].split(";")[0]
    module, qual = sym.split(":", 1)
    dest = PKGSRC / row["package"] / row["version"]
    files = module_files(dest) if dest.is_dir() else {}
    rel = files.get(module)
    if rel is None:
        return "no source", "module not found in the unpacked distribution"
    src = (dest / rel).read_text(errors="replace")
    spans = {s.qualname: s for s in function_spans(parse(src))}
    span = spans.get(qual)
    simple = qual.rsplit(".", 1)[-1]
    if simple.startswith("__") and simple.endswith("__") and simple not in OK_DUNDER:
        return "unmodelled dunder", simple
    if span is not None and decorators(span.node) & PROPS:
        return "property", ",".join(sorted(decorators(span.node) & PROPS))
    if "." in qual:
        cls = qual.rsplit(".", 1)[0].split(".")[0]
        for n in ast.walk(parse(src)):
            if isinstance(n, ast.ClassDef) and n.name == cls and any(k.arg == "metaclass" for k in n.keywords):
                return "metaclass", cls
    if row["basis"] in ("package-not-imported", "module-not-imported"):
        return "module not imported", "no reached code imports this module: subprocess, plugin loading or a dynamic import"
    sites = call_sites([dest / r for r in files.values()], simple)
    if sites:
        return "unresolved call site", "; ".join(f"{row['package']}:{s}" for s in sites)
    return "no static call site", "no call named " + simple + " in the distribution"


def main(path: Path) -> None:
    rows = list(csv.DictReader(path.open()))
    for r in rows:
        r["root_cause"], r["evidence"] = classify(r)
    keys = list(rows[0]) if rows else []
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    c = collections.Counter((r["config"] + ("/" + r["kind"] if r.get("kind") else ""), r["root_cause"]) for r in rows)
    with path.with_name(path.stem + "_classes.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["config", "root_cause", "count"])
        for (cfg, cause), n in sorted(c.items()):
            w.writerow([cfg, cause, n])
    print(dict(c))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
