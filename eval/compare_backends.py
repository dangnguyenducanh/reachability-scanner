"""E5: my call graph against JARVIS (`--decy`) and PyCG on repositories of the corpus, test entry points.

    python eval/compare_backends.py results/backends.csv [--max 12] [OWNER/NAME ...]

For every selected repository (accepted, scanned, at most 80 test files so that the other tools finish):
  * E = project functions (outside tests) whose body a test executed (ground truth, eval/ground_truth.py);
  * each tool gets the test files as entry points; "reached" = project function names reachable in its edge list
    (own: reached nodes of the call graph) -- recall = |E & reached| / |E|;
  * agreement = Jaccard index of the reached project-function sets, per pair of tools;
  * JARVIS also sees the unpacked dependencies (`--decy`, own too); PyCG sees the project only (it cannot cross into
    installed packages reliably, SPEC D3), so "Y_dep" is reported for own and JARVIS only: of the alerts whose vulnerable
    function a test executed (positives Z), how many have a symbol the tool reaches.
Every tool runs under the same wall limit and cores 5-7; a timeout or error is a result (written in `error`).
"""
from __future__ import annotations

import csv
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "eval"))

import cg_backends as cgb  # noqa: E402
from evaluate import PKGSRC, Truth, body_lines  # noqa: E402
from reachscan import report as rep  # noqa: E402
from reachscan.callgraph import MODULE  # noqa: E402
from reachscan.entrypoints import project_modules  # noqa: E402
from reachscan.inventory import read_inventory  # noqa: E402
from reachscan.label import installed  # noqa: E402
from reachscan.sources import Sources  # noqa: E402
from reachscan.symbols import function_spans, parse  # noqa: E402

TEST_PATH = ("test", "tests", "testing", "conftest", "test_")
LIMIT_S = 400


def is_test_module(mod: str) -> bool:
    parts = mod.split(".")
    return any(p in ("tests", "test", "testing") or p.startswith("test_") or p.endswith("_test") or p == "conftest" for p in parts)


def executed_project_functions(root: Path, checkout: Path, truth: Truth) -> set[str]:
    """Names `module.qualname` of non-test project functions that a test executed."""
    mods = project_modules(root)
    by_path = {p.resolve(): m for m, p in mods.items()}
    out: set[str] = set()
    for key, lines in truth.lines.items():
        if not key.startswith("repo:"):
            continue
        rel = key[5:]
        p = (checkout / rel).resolve()          # keys are relative to the repository root (/work/repo in the container)
        mod = by_path.get(p)
        if mod is None or is_test_module(mod):
            continue
        try:
            spans = function_spans(parse(p.read_text(errors="replace")))
        except (SyntaxError, OSError):
            continue
        ex = set(lines)
        out.update(f"{mod}.{s.qualname}" for s in spans if body_lines(s.node) & ex)
    return out


def jaccard(a: set, b: set) -> float | None:
    return round(len(a & b) / len(a | b), 3) if (a | b) else None


def main(out: Path, names: list[str], cap: int) -> None:
    repos = [r for r in json.loads((ROOT / "corpus" / "repos.json").read_text()) if r["status"] == "accepted"]
    rows = []
    done = 0
    for r in repos:
        if names and r["full_name"] not in names:
            continue
        if done >= cap:
            break
        id_ = r["full_name"].replace("/", "__")
        scan_f = ROOT / "data" / "scan" / f"{id_}.json"
        if not scan_f.exists() or not (ROOT / "data" / "gt" / id_ / "executed.json.gz").exists():
            continue
        sub = str(Path(r["lockfile"]).parent)
        checkout = ROOT / "data" / "corpus" / "checkout" / id_
        root = checkout / sub
        mods = project_modules(root)
        test_files = sorted(p for m, p in mods.items() if is_test_module(m) and (p.name.startswith("test_") or p.name.endswith("_test.py")))
        if not test_files or len(test_files) > 80:
            print(f"skip {r['full_name']}: {len(test_files)} test files")
            continue
        truth = Truth(id_)
        E = executed_project_functions(root, checkout, truth)
        proj_funcs_all = set()
        for m, p in mods.items():
            if is_test_module(m):
                continue
            try:
                proj_funcs_all |= {f"{m}.{s.qualname}" for s in function_spans(parse(p.read_text(errors="replace")))}
            except (SyntaxError, OSError):
                pass
        E &= proj_funcs_all
        if len(E) < 5:
            print(f"skip {r['full_name']}: only {len(E)} executed project functions")
            continue
        inv = read_inventory([checkout / r["lockfile"]], root)
        cache = ROOT / "data" / "cache"
        sources = Sources(cache, offline=True)
        dists = []
        for p in inv.packages:
            if installed(p.markers):
                try:
                    dists.append(sources.fetch(p))
                except Exception:
                    pass
        proj_roots = [root]
        entry_files = [str(p.relative_to(root)) for p in test_files]
        # ---------------- own
        t0 = time.perf_counter()
        keep: dict = {}
        load0 = os.getloadavg()[0]
        entries, gstats, secs = rep.analyse(root, inv, [], sources, "tests", None, 3, keep=keep)
        own_s = time.perf_counter() - t0
        cg = keep["cg"]
        reach_all = {"own_firm": {f"{m}.{q}" for m, q in cg.firm if q != MODULE},
                     "own_firm+weak": {f"{m}.{q}" for m, q in cg.weak if q != MODULE}}
        info = {"own_firm": {"seconds": own_s, "nodes": gstats["nodes"], "edges": gstats["edges"], "error": ""},
                "own_firm+weak": {"seconds": own_s, "nodes": gstats["nodes"], "edges": gstats["edges"], "error": ""}}
        # ---------------- JARVIS and PyCG, same entry files; names with a leading `src.` are the src/ layout of the merged tree
        norm = lambda n: n[4:] if n.startswith("src.") and (root / "src").is_dir() else n   # noqa: E731
        # src layout: the tools resolve `import flask` against the merged tree's top level, so src/ contents go there too
        proj = ([root / "src"] if (root / "src").is_dir() else []) + [root]
        for tool, roots in (("jarvis", proj + dists), ("pycg", proj)):
            res = cgb.run_backend(tool, roots, entry_files, timeout=LIMIT_S)
            nodes = set(res["edges"]) | {c for v in res["edges"].values() for c in v}
            starts = [n for n in nodes if is_test_module(norm(n))]          # pytest runs every test: all test-module names are starts
            reach_all[tool] = {norm(n) for n in cgb.reached(res["edges"], starts)} if res["ok"] else set()
            info[tool] = {"seconds": res["seconds"], "nodes": len(nodes), "edges": sum(len(v) for v in res["edges"].values()), "error": res["error"] or ""}
        reached = {t: v & proj_funcs_all for t, v in reach_all.items()}
        # ---------------- dependency symbols of dynamic positives (Y_dep): does the tool reach any executed vulnerable symbol?
        scan = json.loads(scan_f.read_text())
        pos = []
        for a in scan["modes"]["tests"]["alerts"]:
            funcs = [s for s in a["symbols"] if s["kind"] == "function"]
            if funcs and any(truth.symbol(a["package"], a["version"], s) == "executed" for s in funcs):
                pos.append({f"{s['module']}.{s['qualname']}" for s in funcs})
        for tool, rset in reached.items():
            rows.append({"repo": r["full_name"], "tool": tool, "test_files": len(test_files), "executed_project_functions": len(E),
                         "reached_project_functions": len(rset), "recall_of_executed": round(len(E & rset) / len(E), 3),
                         "seconds": round(info[tool]["seconds"], 1), "nodes": info[tool]["nodes"], "edges": info[tool]["edges"],
                         "error": info[tool]["error"], "load_average": round(load0, 1),
                         "jaccard_vs_own_firm": jaccard(rset, reached["own_firm"]), "jaccard_vs_jarvis": jaccard(rset, reached["jarvis"]),
                         "jaccard_vs_pycg": jaccard(rset, reached["pycg"]),
                         "positives_Z": len(pos), "positives_with_symbol_reached": "" if tool == "pycg" else sum(bool(p & reach_all[tool]) for p in pos)})
        print(f"{r['full_name']}: |E|={len(E)} " + " ".join(f"{t}={len(E & s)}" for t, s in reached.items()), flush=True)
        done += 1
        keys = list(dict.fromkeys(k for x in rows for k in x))
        with out.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            w.writerows(rows)


if __name__ == "__main__":
    a = sys.argv[1:]
    cap = int(a[a.index("--max") + 1]) if "--max" in a else 12
    rest = [x for i, x in enumerate(a) if i > 0 and x != "--max" and a[i - 1] != "--max"]
    main(Path(a[0]), rest, cap)
