"""Adapter: run JARVIS (`jarviscg`) and PyCG on a project and return one common shape.

    run_backend("jarvis" | "pycg", roots, entry_files) -> {"ok", "seconds", "edges": {caller: [callee]}, "error"}

Both tools analyse one source tree (`--package`), so the project root(s) and the unpacked distribution roots
are first merged into a temporary tree (a copy of the `*.py` files; the first root wins a name clash).  Names are
dotted `module.qualname`, the same shape as reachscan's `module:qualname` with the colon turned into a dot.
Each tool runs from its own virtualenv (`.venv-jarvis`, Python 3.13; `.venv-pycg`, Python 3.10, because PyCG 0.0.8
fails on 3.11+, see eval/requirements-pycg.txt); nothing from the analysed code is executed by either tool
(both parse and resolve statically).
"""
from __future__ import annotations

import json
import os
import resource
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TIMEOUT_S = 600


def merge_roots(roots: list[Path], dest: Path) -> None:
    for r in roots:
        for p in sorted(r.rglob("*.py")):
            t = dest / p.relative_to(r)
            if not t.exists():
                t.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, t)


def _cmd(name: str, out: Path, entry_files: list[str]) -> list[str]:
    if name == "jarvis":
        return [str(ROOT / ".venv-jarvis/bin/jarviscg"), "--package", ".", "--decy", "-o", str(out), *entry_files]
    if name == "pycg":
        return [str(ROOT / ".venv-pycg/bin/python"), "-W", "ignore", "-m", "pycg", "--package", ".", "-o", str(out),
                *entry_files]
    raise ValueError(name)


def run_backend(name: str, roots: list[Path], entry_files: list[str], timeout: int = TIMEOUT_S) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"cg-{name}-") as td:
        tree = Path(td) / "tree"
        tree.mkdir()
        merge_roots(roots, tree)
        out = Path(td) / "out.json"
        t0 = time.perf_counter()
        try:
            p = subprocess.run(_cmd(name, out, entry_files), cwd=tree, capture_output=True, text=True, timeout=timeout,
                               env={**os.environ, "PYTHONNOUSERSITE": "1"},
                               # shared host: a runaway analysis must not take more than 6 GB (project cap 12 GB)
                               preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (6 << 30, 6 << 30)))
        except subprocess.TimeoutExpired:
            return {"ok": False, "seconds": float(timeout), "edges": {}, "error": f"timeout after {timeout}s"}
        secs = time.perf_counter() - t0
        if p.returncode != 0 or not out.exists():
            return {"ok": False, "seconds": secs, "edges": {}, "error": (p.stderr.strip().splitlines() or ["failed"])[-1][:300]}
        try:
            edges = json.loads(out.read_text())
        except ValueError as e:
            return {"ok": False, "seconds": secs, "edges": {}, "error": f"unreadable output: {e}"}
        return {"ok": True, "seconds": secs, "edges": {k: sorted(v) for k, v in edges.items()}, "error": None}


def reached(edges: dict[str, list[str]], starts: list[str]) -> set[str]:
    """Names reachable from `starts` (plain BFS; the tools give no entry-point semantics of their own)."""
    seen, todo = set(starts), list(starts)
    while todo:
        for c in edges.get(todo.pop(), ()):
            if c not in seen:
                seen.add(c)
                todo.append(c)
    return seen
