"""Own call graph vs JARVIS vs PyCG on the 75-case micro-benchmark (`tests/callgraph_cases`).

    python eval/backends_micro.py results/backends_micro.csv

Each case has a known answer for "does the entry reach vulnlib.core:danger" (reachable / unreachable twin);
`unknown` cases (dynamic constructs) are listed but are not scored, because the other two tools have no such
label: they can only say yes or no.  For JARVIS and PyCG "reaches" = the dotted name of the symbol is reachable
in their edge list from the entry function and its module.
"""
from __future__ import annotations

import csv
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "eval"))

import cg_backends as cgb  # noqa: E402
import test_callgraph_cases as tc  # noqa: E402


def one(case: Path) -> dict:
    head, _ = tc.parse_case(case)
    with tempfile.TemporaryDirectory(prefix="micro-") as td:
        tmp = Path(td)
        alert, _entries = tc.run_case(case, tmp)
        row = {"case": case.stem, "expect": head["expect"], "own": alert["label"], "own_basis": alert["basis"]}
        vuln = head.get("vuln", "vulnlib.core:danger")
        entry = head.get("entry", "app:main")
        emod, eq = entry.split(":")
        starts = [emod] + ([] if eq == "<main>" else [f"{emod}.{eq}"])
        target = vuln.replace(":", ".") if vuln != "-" else None
        roots = [tmp / "proj", tmp / "dist"]
        for name in ("jarvis", "pycg"):
            r = cgb.run_backend(name, roots, [emod.replace(".", "/") + ".py"], timeout=120)
            row[f"{name}_s"] = round(r["seconds"], 2)
            if not r["ok"]:
                row[name] = "error"
                row[f"{name}_error"] = r["error"]
            else:
                row[name] = "reachable" if target and target in cgb.reached(r["edges"], starts) else "unreachable"
    return row


def score(rows: list[dict], tool: str) -> dict:
    pos = [r for r in rows if r["expect"] == "reachable"]
    neg = [r for r in rows if r["expect"] == "unreachable"]
    tp = sum(r[tool] == "reachable" for r in pos)
    fp = sum(r[tool] == "reachable" for r in neg)
    err = sum(r[tool] == "error" for r in rows)
    return {"tool": tool, "positives": len(pos), "true_pos": tp, "recall": round(tp / len(pos), 3),
            "negatives": len(neg), "false_pos": fp, "errors": err,
            "seconds_total": round(sum(r.get(f"{tool}_s", 0) for r in rows), 1)}


def main(out: Path) -> None:
    rows = []
    for case in tc.CASES:
        rows.append(one(case))
        print(rows[-1]["case"], {k: rows[-1][k] for k in ("expect", "own", "jarvis", "pycg")}, flush=True)
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with out.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    summ = []
    for tool in ("own", "jarvis", "pycg"):
        for r in rows:       # own: `unknown` counts as "kept", i.e. not unreachable
            if tool == "own":
                r["own_cmp"] = "reachable" if r["own"] in ("reachable", "unknown") else "unreachable"
        s = score([{**r, "own": r["own_cmp"]} if tool == "own" else r for r in rows], tool)
        summ.append(s)
        print(s)
    with out.with_name(out.stem + "_summary.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summ[0]))
        w.writeheader()
        w.writerows(summ)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
