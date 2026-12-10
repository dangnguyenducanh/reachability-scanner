"""Micro-benchmark of the call graph and the labels (SPEC M3): every `tests/callgraph_cases/*.case` is a tiny
project plus a fake distribution `vulnlib`, and states the label the analysis must give.

Case file format (txtar style):
    # expect: reachable|unknown|unreachable      required
    # basis:  symbol-path                        optional, prefix match
    # groups: grp.a,grp.b                        optional: entry-point groups vulnlib registers
    # vuln:   vulnlib.core:danger                optional ("-" = the fix could not be mapped to a function)
    # entry:  app:main                           optional, module:qualname ("app:<main>" = script block)
    # why:    free text
    === proj/app.py                              files of the analysed project
    === dist/vulnlib/core.py                     files of a distribution; the first directory is its name
If a case has no `dist/vulnlib/` file, the default `vulnlib` (core.py with danger, other, Engine) is used.
Most cases come with a twin that is identical except that the call is missing: the twin must be `unreachable`.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from reachscan.callgraph import CallGraph, Program
from reachscan.entrypoints import find_entries, project_modules
from reachscan.inventory import Inventory, Pkg
from reachscan.label import label_alerts

CASES = sorted((Path(__file__).parent / "callgraph_cases").glob("*.case"))
DEFAULT_DIST = {
    "dist/vulnlib/__init__.py": "",
    "dist/vulnlib/core.py": '''def danger():
    return 1


def other():
    return 2


class Engine:
    def __init__(self):
        self.v = 1

    def danger_method(self):
        return 1

    def safe(self):
        return 0
''',
}


def parse_case(path: Path) -> tuple[dict, dict[str, str]]:
    head, files, cur = {}, {}, None
    for line in path.read_text().splitlines():
        if line.startswith("=== "):
            cur = line[4:].strip()
            files[cur] = []
        elif cur is None:
            if line.startswith("# ") and ":" in line:
                k, v = line[2:].split(":", 1)
                head[k.strip()] = v.strip()
        else:
            files[cur].append(line)
    return head, {k: "\n".join(v) + "\n" for k, v in files.items()}


def run_case(path: Path, tmp: Path) -> tuple[dict, list[str]]:
    head, files = parse_case(path)
    if not any(f.startswith("dist/vulnlib/") for f in files):
        files = {**DEFAULT_DIST, **files}
    for rel, text in files.items():
        f = tmp / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    prog = Program()
    proj = tmp / "proj"
    prog.add(project_modules(proj), None)
    dists = sorted(d.name for d in (tmp / "dist").iterdir() if d.is_dir())
    for d in dists:
        mods = {}
        for p in (tmp / "dist" / d).rglob("*.py"):
            parts = list(p.relative_to(tmp / "dist").with_suffix("").parts)
            if parts[-1] == "__init__":
                parts.pop()
            mods[".".join(parts)] = p
        prog.add(mods, d)
        if d == "vulnlib" and head.get("groups"):
            prog.dist_groups[d] = set(head["groups"].split(","))
    entries = find_entries(prog, proj, "prod", [head.get("entry", "app:main")])
    assert entries.nodes, entries.notes
    prog.closure(sorted({m for m, _q in entries.nodes}))
    cg = CallGraph(prog)
    cg.run(entries.nodes)
    vuln = head.get("vuln", "vulnlib.core:danger")
    syms, pkg = [], "vulnlib"
    if vuln != "-":
        mod, q = vuln.split(":")
        pkg = prog.files[mod].dist if mod in prog.files else mod.split(".")[0]
        syms = [{"module": mod, "qualname": q, "kind": "module" if q == "<module>" else "function", "confidence": "verified"}]
    alert = {"id": "X", "package": pkg, "version": "1.0", "label": "unknown", "basis": "x", "symbols": syms,
             "mapping": {"unmapped_reason": None}, "witness": [], "hazards": []}
    inv = Inventory(packages=[Pkg(d, "1.0", True, "requirements.txt") for d in dists])
    label_alerts([alert], inv, prog, cg, {})
    return alert, [str(e) for e in entries.nodes]


def test_there_are_at_least_forty_cases():
    assert len(CASES) >= 40


@pytest.mark.parametrize("case", CASES, ids=[c.stem for c in CASES])
def test_case(case: Path, tmp_path):
    head, _ = parse_case(case)
    alert, _ = run_case(case, tmp_path)
    got = f"{alert['label']}/{alert['basis']}"
    assert alert["label"] == head["expect"], f"{case.stem}: expected {head['expect']}, got {got} ({head.get('why', '')})"
    if "basis" in head:
        assert alert["basis"].startswith(head["basis"]), f"{case.stem}: expected basis {head['basis']}, got {got}"
    if alert["label"] == "reachable":
        assert alert["witness"], "reachable needs a witness path"
