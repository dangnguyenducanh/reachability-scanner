"""Why do 'reachable' alerts have no test execution?  (precision lower bound, SPEC 6.4)

    python eval/reachable_unexecuted.py results/reachable_unexecuted.csv

For every alert the test-entry scan calls `reachable` whose function symbols no test executed, say whether the module of
the symbol was imported at all while the tests ran (some line of the file executed) or not.  A module that never ran
means the static path ends in code the tests did not load (a platform branch, an optional feature, a registry entry);
a module that ran but a function that did not means the tests simply did not call it.  Both are consistent with an
over-approximating graph or with tests that under-approximate real use; this only separates the two.
"""
import collections
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))
from evaluate import HARNESS  # noqa: E402
from truth import Truth  # noqa: E402


def main(out: Path) -> None:
    c = collections.Counter()
    for r in json.loads((ROOT / "corpus" / "repos.json").read_text()):
        if r["status"] != "accepted":
            continue
        id_ = r["full_name"].replace("/", "__")
        scan = json.loads((ROOT / "data" / "scan" / f"{id_}.json").read_text())
        truth = Truth(id_)
        for a in scan["modes"]["tests"]["alerts"]:
            funcs = [s for s in a["symbols"] if s["kind"] == "function"]
            if a["label"] != "reachable" or not funcs or HARNESS.match(a["package"]):
                continue
            st = [truth.symbol(a["package"], a["version"], s) for s in funcs]
            if "executed" in st or any(t in ("no_data", "file_mismatch") for t in st):
                continue
            ran = False
            for s in funcs:
                info = truth._file(a["package"], a["version"], s["module"])
                ran |= bool(info and info[2] and truth.lines.get(info[2]))
            c["module ran, function not called by the tests" if ran else "module never loaded by the tests"] += 1
    with out.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["reachable_alert_without_execution", "count"])
        w.writerows(c.most_common())
    print(dict(c))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
